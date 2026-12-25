use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Failure, FailureKind, Report, Service};
use gwz_credentials::{Agent, AgentError};
use gwz_pool::{Key, Place};
use russh::client::{self, AuthResult, DisconnectReason, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{
    AlgorithmKind, Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, Error,
    Preferred, cipher, kex,
};
use tokio::net::lookup_host;
use tokio::runtime::Handle;
use tokio::sync::watch;

use crate::command;
use crate::engine::Engine;
use crate::known_hosts::KnownHosts;
use crate::reach::reach;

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

/// After this time without a word from the server it is asked for one, and a connection
/// is dead after four times that. So a router between does not forget a connection on
/// which a hook runs, or a pack is made, for long. 1.0.22 has the system do the same.
const ASK_FOR_LIFE: Duration = Duration::from_secs(60);

/// A connection to a server whose host key was found in order.
pub(crate) struct Session {
    engine: Engine,
    handle: client::Handle<Server>,
    seen: Arc<Seen>,
    /// What it took to open.
    pub(crate) spent: Report,
}

/// What the library has told about the server.
#[derive(Default)]
struct Seen {
    /// It says that it runs on Windows.
    windows: AtomicBool,
    /// The last service that it closed.
    closed: watch::Sender<Option<ChannelId>>,
}

/// Does `work` with `context`, or for no longer than `limit`: then it fails with `text`.
fn timely<T>(
    context: &CallContext,
    limit: Option<Duration>,
    text: &str,
    work: impl FnOnce(&CallContext) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let end = limit.and_then(|limit| Instant::now().checked_add(limit));
    let limited = end.map_or_else(|| context.clone(), |end| context.with_deadline(end));
    work(&limited).map_err(|failure| match failure.kind() {
        FailureKind::TimedOut if context.check().is_ok() => {
            Failure::new(FailureKind::TimedOut, text).with_source(failure)
        }
        _ => failure,
    })
}

/// Connects and checks the host key. The library calls [`Server::check_server_key`]
/// within the key exchange, which is over before anything can be sent.
pub(crate) fn connect(
    engine: Engine,
    context: &CallContext,
    limit: Option<Duration>,
    to: &Key,
    known: KnownHosts,
) -> Result<Session, Failure> {
    let mut config = client::Config::default();
    let usual = Preferred::DEFAULT;
    config.preferred = Preferred {
        key: known.kinds().into(),
        kex: [&*usual.kex, &MORE_EXCHANGES].concat().into(),
        cipher: [&*usual.cipher, &MORE_CIPHERS].concat().into(),
        ..usual
    };
    config.keepalive_interval = Some(ASK_FOR_LIFE);
    let seen = Arc::<Seen>::default();
    let server = Server {
        known,
        seen: Arc::clone(&seen),
    };
    let silent = "the host did not answer in time";
    let socket = timely(context, limit, silent, |context| {
        let connected = engine.run(context, async {
            let socket = reach(lookup_host((&*to.host, to.port)).await?).await?;
            // Else each small request waits for the answer to the packet before it.
            socket.set_nodelay(true)?;
            Ok(socket)
        })?;
        connected.map_err(unreachable)
    })?;
    let mute = "the host accepted the connection and then did not answer in time";
    let handle = timely(context, limit, mute, |context| {
        let handle = client::connect_stream(Arc::new(config), socket, server);
        engine.run(context, handle)?.map_err(End::connect_failure)
    })?;
    Ok(Session {
        engine,
        handle,
        seen,
        spent: Report::default(),
    })
}

impl Session {
    /// Signs in with the first key of the agent at `place`.
    pub(crate) fn sign_in(
        &mut self,
        context: &CallContext,
        user: &str,
        place: &Path,
    ) -> Result<(), Failure> {
        let handle = &mut self.handle;
        self.engine.run(context, async {
            let mut agent = Agent::connect(place).await.map_err(no_signature)?;
            let keys = agent.keys().await.map_err(no_signature)?;
            let Some(key) = keys.first().cloned() else {
                return Err(refusal("the SSH agent holds no key; add one with ssh-add"));
            };
            let hash = match key.algorithm().is_rsa() {
                true => match handle.best_supported_rsa_hash().await {
                    Ok(hash) => hash.flatten(),
                    Err(_) => return Err(cause(handle).await.sign_in_failure()),
                },
                false => None,
            };
            let answer = handle.authenticate_publickey_with(user, key, hash, &mut agent);
            match answer.await {
                Ok(AuthResult::Success) => Ok(()),
                // The library says this also when the connection ended.
                Ok(AuthResult::Failure {
                    remaining_methods, ..
                }) if remaining_methods.is_empty() => Err(cause(handle).await.sign_in_failure()),
                Ok(AuthResult::Failure { .. }) if keys.len() > 1 => Err(refusal(
                    "the server refused the first key of the SSH agent, and GWZ does not try the \
                     others over this connection yet",
                )),
                Ok(AuthResult::Failure { .. }) => Err(refused_key()),
                Err(AgentError::SessionEnded) => Err(cause(handle).await.sign_in_failure()),
                Err(error) => Err(no_signature(error)),
            }
        })?
    }

    /// Makes room for a service, which shows whether the connection still works.
    pub(crate) fn channel(
        &mut self,
        context: &CallContext,
        limit: Option<Duration>,
    ) -> Result<Channel<Msg>, Failure> {
        let (engine, handle) = (&self.engine, &mut self.handle);
        let silent = "the server did not answer in time";
        timely(context, limit, silent, |context| {
            engine.run(context, async {
                match handle.channel_open_session().await {
                    Ok(channel) => Ok(channel),
                    Err(error @ Error::ChannelOpenFailure(_)) => Err(End::Broke(error).failure()),
                    Err(_) => Err(cause(handle).await.failure()),
                }
            })?
        })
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
        let handle = &mut self.handle;
        self.engine.run(context, async {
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
        let text = "the server ended the connection before the sign-in; it may have too many";
        Failure::new(FailureKind::Busy, text).with_source(failure)
    }

    /// The same during the sign-in. There a server that says goodbye refuses, as
    /// `sshd` does after the last key it allows. One that just goes is lost.
    fn sign_in_failure(self) -> Failure {
        match self {
            Self::Goodbye(reason) if !matches!(reason, Disconnect::TooManyConnections) => {
                refused_key()
            }
            Self::Broke(Error::NoAuthMethod) => refused_key(),
            end => end.failure(),
        }
    }
}

fn refusal(text: &str) -> Failure {
    Failure::new(FailureKind::SignInRefused, text)
}

fn refused_key() -> Failure {
    refusal("the server refused the key of the SSH agent")
}

fn no_signature(error: AgentError) -> Failure {
    refusal(&error.to_string()).with_source(error)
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
