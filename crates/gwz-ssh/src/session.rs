mod sign_in;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use gwz_connect::{CallContext, Failure, FailureKind, Report, Service, Stall};
use gwz_credentials::Identity;
use gwz_pool::{Key, Place};
use russh::client::{self, DisconnectReason, Msg};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::{
    AlgorithmKind, Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, Error,
    Preferred, cipher, kex,
};
use tokio::net::{TcpStream, lookup_host};
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::engine::Engine;
use crate::known_hosts::KnownHosts;
use crate::reach::reach;
use crate::{Limits, command};

pub(crate) use sign_in::{Proof, Proved};

/// What 1.0.22 offers too and the library does not by default. The first that the
/// server has is used, so these come last. Neither has anything with SHA-1. 1.0.22 also
/// has CBC ciphers; GWZ leaves them out.
const MORE_EXCHANGES: [kex::Name; 7] = [
    kex::MLKEM768NISTP256_SHA256,
    kex::MLKEM1024NISTP384_SHA384,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
];
const MORE_CIPHERS: [cipher::Name; 1] = [cipher::AES_128_GCM];

/// A connection to a server whose host key was found in order.
pub(crate) struct Session {
    engine: Engine,
    handle: client::Handle<Server>,
    seen: Arc<Seen>,
    pub(crate) limits: Limits,
    /// The key that the server accepted, if it was a key.
    pub(crate) key: Option<Identity>,
    /// The keys that it was offered before. Nothing if it wanted more than one.
    pub(crate) refused: Option<Vec<Identity>>,
    /// What it took to open.
    pub(crate) spent: Report,
    /// The last operation that may use it.
    pub(crate) operation: u64,
}

/// What the library has told about the server.
#[derive(Default)]
struct Seen {
    /// It says that it runs on Windows.
    windows: AtomicBool,
    /// The last service that it closed.
    closed: watch::Sender<Option<ChannelId>>,
    /// The host key that it has shown.
    host_key: Mutex<Option<PublicKey>>,
}

impl Seen {
    fn host_key(&self) -> MutexGuard<'_, Option<PublicKey>> {
        self.host_key.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Connects and checks the host key. The library calls [`Server::check_server_key`]
/// within the key exchange, which is over before anything can be sent. The socket is
/// there to see the server hang up, for a time when the library does not look.
pub(crate) fn connect(
    engine: Engine,
    context: &CallContext,
    limits: Limits,
    to: &Key,
    known: KnownHosts,
) -> Result<(Session, TcpStream), Failure> {
    let mut config = client::Config::default();
    let usual = Preferred::DEFAULT;
    config.preferred = Preferred {
        key: known.kinds().into(),
        kex: [&*usual.kex, &MORE_EXCHANGES].concat().into(),
        cipher: [&*usual.cipher, &MORE_CIPHERS].concat().into(),
        ..usual
    };
    config.keepalive_interval = Some(limits.life);
    let seen = Arc::<Seen>::default();
    let server = Server {
        known,
        seen: Arc::clone(&seen),
    };
    let stall = Stall::new(limits.silence, "the host did not answer in time");
    let connected = engine.run(context, &stall, async {
        let socket = reach(lookup_host((&*to.host, to.port)).await?).await?;
        // Else each small request waits for the answer to the packet before it.
        socket.set_nodelay(true)?;
        let socket = socket.into_std()?;
        let same = TcpStream::from_std(socket.try_clone()?)?;
        Ok((TcpStream::from_std(socket)?, same))
    })?;
    let (socket, same) = connected.map_err(unreachable)?;
    let mute = "the host accepted the connection and then did not answer in time";
    // The library starts its part of the work where this runs.
    let handle = client::connect_stream(Arc::new(config), socket, server);
    let handle = engine.runtime.spawn(handle);
    let handle = engine.run(context, &Stall::new(limits.silence, mute), handle)?;
    // The other error is a panic in there.
    let handle = handle.unwrap_or_else(|_| Err(Error::Inconsistent.into()));
    let session = Session {
        engine,
        handle: handle.map_err(End::connect_failure)?,
        seen,
        limits,
        key: None,
        refused: None,
        spent: Report::default(),
        operation: 0,
    };
    Ok((session, same))
}

impl Session {
    /// Whether `known` still lists the host key that the server has shown.
    fn is_known(&self, known: &KnownHosts) -> bool {
        let key = self.seen.host_key();
        key.as_ref().is_some_and(|key| known.check(key).is_ok())
    }

    /// Makes room for a service, which shows whether the connection still works.
    pub(crate) fn channel(&mut self, context: &CallContext) -> Result<Channel<Msg>, Failure> {
        let (stall, handle) = (self.silence(), &mut self.handle);
        self.engine.run(context, &stall, async {
            match handle.channel_open_session().await {
                Ok(channel) => Ok(channel),
                Err(error @ Error::ChannelOpenFailure(_)) => Err(End::Broke(error).failure()),
                Err(_) => Err(cause(handle).await.failure()),
            }
        })?
    }

    /// The time that the server has for whatever it owes.
    pub(crate) fn silence(&self) -> Stall {
        Stall::new(self.limits.silence, "the server did not answer in time")
    }

    pub(crate) fn on_windows(&self) -> bool {
        self.seen.windows.load(Ordering::Relaxed)
    }

    /// Starts `service` for the repository at `path`.
    pub(crate) fn start(
        &mut self,
        context: &CallContext,
        channel: &mut Channel<Msg>,
        service: Service,
        path: &str,
    ) -> Result<(), Failure> {
        let line = command::line(service, path, self.on_windows())?;
        let (stall, handle) = (self.silence(), &mut self.handle);
        self.engine.run(context, &stall, async {
            if channel.exec(true, line).await.is_err() {
                return Err(cause(handle).await.failure());
            }
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => return Ok(()),
                    Some(ChannelMsg::Failure | ChannelMsg::Close) => {
                        let text = "the server does not run Git's service for this user";
                        return Err(Failure::new(FailureKind::ServerRefused, text));
                    }
                    Some(ChannelMsg::Data { .. }) => {
                        return Err(End::Broke(Error::Inconsistent).failure());
                    }
                    Some(_) => {}
                    None => return Err(cause(handle).await.failure()),
                }
            }
        })?
    }

    /// Tells which service the server has closed last.
    pub(crate) fn closed(&self) -> watch::Receiver<Option<ChannelId>> {
        self.seen.closed.subscribe()
    }

    /// Where work can go on beside the callers, for as long as the connection lasts.
    pub(crate) fn runtime(&self) -> Handle {
        self.engine.runtime.clone()
    }

    /// Closes the connection and then gives the place back. Nobody waits for that.
    pub(crate) fn close(self, place: Place) {
        drop(self.handle);
        self.engine.end(place);
    }

    /// Why the connection ended, waiting until it has.
    pub(crate) async fn ended(&mut self) -> Failure {
        cause(&mut self.handle).await.failure()
    }
}

async fn cause(handle: &mut client::Handle<Server>) -> End {
    match handle.await {
        Err(end) => end,
        Ok(()) => End::Broke(Error::Disconnect),
    }
}

/// What the library asks and tells while it holds the connection.
struct Server {
    known: KnownHosts,
    seen: Arc<Seen>,
}

impl client::Handler for Server {
    type Error = End;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, End> {
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.known.check(key).map_err(End::Untrusted)?;
                *self.seen.host_key() = Some(key.clone());
                Ok(true)
            }
            PublicKeyOrCertificate::Certificate(_) => Ok(false),
        }
    }

    async fn kex_done(
        &mut self,
        _: Option<&[u8]>,
        _: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), End> {
        let windows = command::on_windows(session.remote_sshid());
        self.seen.windows.store(windows, Ordering::Relaxed);
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut client::Session) -> Result<(), End> {
        self.seen.closed.send_replace(Some(id));
        Ok(())
    }

    /// An error given here is what [`cause`] gets.
    async fn disconnected(&mut self, reason: DisconnectReason<End>) -> Result<(), End> {
        Err(match reason {
            DisconnectReason::ReceivedDisconnect(info) => End::Goodbye(info.reason_code),
            DisconnectReason::Error(end) => end,
        })
    }
}

/// How a connection ended.
#[derive(Debug)]
pub(crate) enum End {
    /// By us, for its host key.
    Untrusted(Failure),
    /// By the server, with a reason.
    Goodbye(Disconnect),
    Broke(Error),
}

impl From<Error> for End {
    fn from(error: Error) -> Self {
        Self::Broke(error)
    }
}

impl End {
    fn failure(self) -> Failure {
        use FailureKind::{Busy, ConnectionLost, Protocol, ServerIdentity, ServerRefused};
        let lost = "the server ended the connection";
        let confused = "the server and GWZ do not understand each other's SSH";
        let (kind, text) = match &self {
            Self::Untrusted(_) => (ServerIdentity, ""),
            Self::Goodbye(Disconnect::TooManyConnections)
            | Self::Broke(Error::ChannelOpenFailure(ChannelOpenFailure::ResourceShortage)) => {
                (Busy, "the server has too many connections")
            }
            Self::Goodbye(
                Disconnect::ProtocolError
                | Disconnect::KeyExchangeFailed
                | Disconnect::MACError
                | Disconnect::CompressionError
                | Disconnect::ProtocolVersionNotSupported,
            ) => (Protocol, confused),
            Self::Goodbye(
                Disconnect::HostNotAllowedToConnect | Disconnect::ServiceNotAvailable,
            )
            | Self::Broke(Error::ChannelOpenFailure(_)) => {
                (ServerRefused, "the server refused the connection")
            }
            Self::Goodbye(_)
            | Self::Broke(
                Error::Disconnect | Error::HUP | Error::IO(_) | Error::SendError | Error::RecvError,
            ) => (ConnectionLost, lost),
            Self::Broke(Error::KeepaliveTimeout | Error::InactivityTimeout) => {
                (ConnectionLost, "the server gives no sign of life")
            }
            Self::Broke(Error::NoCommonAlgo {
                kind: AlgorithmKind::Key,
                ..
            }) => (
                ServerIdentity,
                "the server has no host key of a kind that known_hosts lists for it and GWZ \
                 supports",
            ),
            Self::Broke(Error::NoCommonAlgo { .. }) => (
                Protocol,
                "the server knows only encryption that is too old for GWZ",
            ),
            Self::Broke(Error::WrongServerSig | Error::UnknownKey) => {
                (ServerIdentity, "the server did not prove its host key")
            }
            Self::Broke(_) => (Protocol, confused),
        };
        match self {
            Self::Untrusted(failure) => failure,
            Self::Goodbye(_) => Failure::new(kind, text),
            Self::Broke(error) => Failure::new(kind, text).with_source(error),
        }
    }

    /// The same until the key exchange is over. A server that has too many
    /// connections ends some there, often without a reason, as `sshd` does. So a
    /// loss can be tried again.
    fn connect_failure(self) -> Failure {
        let failure = self.failure();
        if failure.kind() != FailureKind::ConnectionLost {
            return failure;
        }
        let text =
            "the server ended the connection before the sign-in; it may have too many connections";
        Failure::new(FailureKind::Busy, text).with_source(failure)
    }

    /// Whether it refuses whoever signs in. There a server says goodbye, as `sshd`
    /// does after the last key it allows. One that just goes is lost.
    fn refuses(&self) -> bool {
        match self {
            Self::Goodbye(reason) => !matches!(reason, Disconnect::TooManyConnections),
            Self::Broke(error) => matches!(error, Error::NoAuthMethod),
            Self::Untrusted(_) => false,
        }
    }
}

fn unreachable(error: io::Error) -> Failure {
    let (kind, text) = match error.kind() {
        io::ErrorKind::TimedOut => (FailureKind::TimedOut, "the host did not answer in time"),
        _ => (
            FailureKind::Unreachable,
            "no connection could be made: the host is not known, refused it or cannot be reached",
        ),
    };
    Failure::new(kind, text).with_source(error)
}
