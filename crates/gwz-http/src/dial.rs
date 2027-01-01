//! Connecting: the look-up of the name, TCP and the encryption, on a thread of its own.

use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::thread;
use std::time::Instant;

use gwz_connect::{CallContext, Failure, FailureKind, Report, Stall, within};
use gwz_pool::{Key, Opener, Place};
use gwz_proxy::Hop;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

use crate::link::{Conn, Stream, Watched};
use crate::session::Signed;
use crate::tls::{self, Trust};
use crate::{Limits, Settings, reach, tunnel};

pub(crate) const LATE: &str = "the server was silent for too long";
const LATE_VIA: &str = "the proxy, or the server behind it, was silent for too long";

type LookUp = fn(&str, u16) -> std::io::Result<Vec<SocketAddr>>;

fn system(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Opens and closes the connections of a pool.
pub(crate) struct Dial {
    limits: Limits,
    /// How a name is looked up: by the system, but in a test.
    look_up: LookUp,
    trust: Arc<Trust>,
    /// The program's version, which a proxy is told.
    version: Arc<str>,
    /// The crypto library was told to get ready.
    ready: Once,
    /// Waits for the sockets of all connections, on one thread. Made for the first one.
    reactor: Mutex<Option<Arc<Runtime>>>,
}

/// Lets go of the runtime. The last to do so, of the connector and the threads that
/// connect, shuts it down, without waiting for what cannot be stopped.
fn let_go(runtime: Arc<Runtime>) {
    if let Some(runtime) = Arc::into_inner(runtime) {
        runtime.shutdown_background();
    }
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dial").finish_non_exhaustive()
    }
}

impl Dial {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            limits: settings.limits,
            look_up: system,
            trust: Arc::new(Trust::new(settings)),
            version: settings.version.as_str().into(),
            ready: Once::new(),
            reactor: Mutex::default(),
        }
    }

    fn reactor(&self) -> Result<Arc<Runtime>, Failure> {
        let mut reactor = self.reactor.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(runtime) = reactor.as_ref() {
            return Ok(Arc::clone(runtime));
        }
        let mut builder = Builder::new_multi_thread();
        let builder = builder.worker_threads(1).thread_name("gwz-http");
        let runtime = builder.enable_all().build().map_err(no_room)?;
        Ok(Arc::clone(reactor.insert(Arc::new(runtime))))
    }

    /// Has the crypto library find its first random number while a name is looked up.
    /// It measures the processor for that, once in a program, for 20 to 60 ms.
    fn get_ready(&self) {
        self.ready.call_once(|| {
            let named = thread::Builder::new().name("gwz-http-random".into());
            // Without it, the first connection waits.
            drop(named.spawn(|| aws_lc_rs::rand::fill(&mut [0])));
        });
    }

    /// Connects on a thread of its own and waits for it only as long as `context` and
    /// the limits allow.
    fn connect(&self, key: &Key, via: Option<Hop>, context: &CallContext) -> Result<Conn, Failure> {
        let runtime = self.reactor()?;
        let late = if via.is_some() { LATE_VIA } else { LATE };
        let stall = Arc::new(Stall::new(self.limits.silence, late));
        let route = Route {
            secure: key.scheme == "https",
            via,
            trust: Arc::clone(&self.trust),
            version: Arc::clone(&self.version),
        };
        if route.secure || route.via.as_ref().is_some_and(|hop| hop.secure) {
            self.get_ready();
        }
        let look_up = self.look_up;
        let (host, port, moved) = (key.host.clone(), key.port, Arc::clone(&stall));
        let (mut found, answer) = oneshot::channel();
        let named = thread::Builder::new().name("gwz-http-connect".into());
        let spawned = named.spawn(move || {
            runtime.block_on(async move {
                let done = tokio::select! {
                    biased;
                    // The caller has left: what was begun is dropped, and so closed.
                    () = found.closed() => return,
                    done = dial(look_up, &host, port, route, moved) => done,
                };
                // Nobody takes it if the caller left just now.
                drop(found.send(done));
            });
            let_go(runtime);
        });
        spawned.map_err(no_room)?;
        let started = Instant::now();
        // None for a limit that no clock reaches.
        let deadline = started.checked_add(self.limits.connect);
        let limited = match deadline {
            Some(deadline) => context.with_deadline(deadline),
            None => context.clone(),
        };
        let answered = within(&limited, &stall, answer).map_err(|failure| {
            context.check().err().unwrap_or_else(|| {
                if deadline.is_none_or(|deadline| Instant::now() < deadline) {
                    return failure;
                }
                let text = "connecting to the server took too long";
                Failure::new(FailureKind::TimedOut, text)
            })
        });
        let mut conn = answered?.map_err(|_| {
            let text = "the connection ended while it was made";
            Failure::new(FailureKind::ConnectionLost, text)
        })??;
        conn.connecting = started.elapsed();
        Ok(conn)
    }
}

impl Drop for Dial {
    fn drop(&mut self) {
        let reactor = self.reactor.get_mut();
        if let Some(runtime) = reactor.unwrap_or_else(PoisonError::into_inner).take() {
            let_go(runtime);
        }
    }
}

fn no_room(error: std::io::Error) -> Failure {
    let text = "the system has no room for another connection";
    Failure::new(FailureKind::Busy, text).with_source(error)
}

/// How a host is reached.
struct Route {
    /// Over TLS.
    secure: bool,
    via: Option<Hop>,
    trust: Arc<Trust>,
    version: Arc<str>,
}

fn watched(inner: Box<dyn Stream>, stall: &Arc<Stall>) -> Watched {
    Watched {
        inner,
        stall: Arc::clone(stall),
        heard: Arc::default(),
        taken: 0,
        deaf: None,
    }
}

/// TLS on `stream`, with a certificate for `host`, which is given too.
async fn encrypt(
    stream: Watched,
    host: &str,
    trust: &Trust,
    stall: &Arc<Stall>,
) -> Result<(Watched, Option<CertificateDer<'static>>), Failure> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| {
        let text = "the address has a host name that no certificate can be for";
        Failure::new(FailureKind::ServerIdentity, text)
    })?;
    let connector = TlsConnector::from(trust.config()?);
    let secured = connector.connect(name, stream).await;
    let secured = secured.map_err(tls::failed)?;
    let shown = secured.get_ref().1.peer_certificates();
    let shown = shown.and_then(|shown| shown.first()).cloned();
    Ok((watched(Box::new(secured), stall), shown))
}

/// TCP to the first of `host`'s addresses that answers.
async fn reach_host(
    look_up: LookUp,
    host: &str,
    port: u16,
    stall: &Stall,
) -> Result<TcpStream, Failure> {
    let unreachable = |error: std::io::Error| {
        let text = "no connection to the server could be made";
        Failure::new(FailureKind::Unreachable, text).with_source(error)
    };
    let places = look_up(host, port).map_err(unreachable)?;
    stall.moved();
    let places = reach::take_turns(places.into_iter());
    let socket = reach::first(places, TcpStream::connect).await;
    socket.map_err(unreachable)
}

/// What a failure on the way to the proxy `hop` is called.
fn of_proxy(failure: Failure, hop: &Hop) -> Failure {
    let text = format!("{failure}; the proxy is the one that {} names", hop.source);
    Failure::new(failure.kind(), text).with_source(failure)
}

/// The same for what names the server, which here is the proxy.
fn as_proxy(failure: Failure) -> Failure {
    let mut text = failure.to_string().replace("server", "proxy");
    if failure.kind() == FailureKind::ServerIdentity {
        text.push_str(" (gwz does not read http.proxySSLCAInfo)");
    }
    Failure::new(failure.kind(), text).with_source(failure)
}

/// The look-up of the name and the check of the certificate block the thread.
async fn dial(
    look_up: LookUp,
    host: &str,
    port: u16,
    route: Route,
    stall: Arc<Stall>,
) -> Result<Conn, Failure> {
    let via = route.via.as_ref();
    let (first, number) = via.map_or((host, port), |hop| (&hop.host, hop.port));
    let socket = reach_host(look_up, first, number, &stall).await;
    let socket = socket.map_err(|failure| match via {
        Some(hop) => of_proxy(as_proxy(failure), hop),
        None => failure,
    })?;
    stall.moved();
    // Only a matter of speed.
    let _ = socket.set_nodelay(true);
    let lost = |error: std::io::Error| {
        let text = "the connection to the server was lost";
        Failure::new(FailureKind::ConnectionLost, text).with_source(error)
    };
    let socket = socket.into_std().map_err(lost)?;
    let look = socket.try_clone().map_err(lost)?;
    let socket = TcpStream::from_std(socket).map_err(lost)?;
    let mut stream = watched(Box::new(socket), &stall);
    if let Some(hop) = via {
        if hop.secure {
            let encrypted = encrypt(stream, &hop.host, &route.trust, &stall).await;
            (stream, _) = encrypted.map_err(|failure| of_proxy(as_proxy(failure), hop))?;
        }
        if route.secure {
            let authority = match host.contains(':') {
                true => format!("[{host}]:{port}"),
                false => format!("{host}:{port}"),
            };
            tunnel::connect(&mut stream, hop, &authority, &route.version)
                .await
                .map_err(|failure| of_proxy(failure, hop))?;
        }
    }
    let mut certificate = None;
    if route.secure {
        (stream, certificate) = encrypt(stream, host, &route.trust, &stall).await?;
    }
    let heard = Arc::new(AtomicU64::new(0));
    stream.heard = Arc::clone(&heard);
    let deaf = Arc::new(AtomicBool::new(false));
    stream.deaf = Some(Arc::clone(&deaf));
    let (sender, link) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| {
            let text = "the connection to the server was lost";
            Failure::new(FailureKind::ConnectionLost, text).with_source(error)
        })?;
    Ok(Conn {
        sender,
        link: Some(link),
        look,
        stall,
        heard,
        deaf,
        certificate,
        signed: Signed::No,
        connecting: Default::default(),
    })
}

impl Opener for Dial {
    type Connection = Conn;
    type Proof = Option<Hop>;

    fn open(&self, key: &Key, via: &Option<Hop>, context: &CallContext) -> Result<Conn, Failure> {
        context.check()?;
        let started = Instant::now();
        self.connect(key, via.clone(), context).map_err(|failure| {
            let connecting = started.elapsed();
            failure.with_report(Report {
                connecting,
                ..Report::default()
            })
        })
    }

    fn close(&self, connection: Conn, place: Place) {
        drop(connection);
        drop(place);
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
