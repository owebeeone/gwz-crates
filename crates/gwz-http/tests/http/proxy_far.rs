//! A small proxy in the test's own process: `CONNECT`, and requests with the whole
//! address. Whatever host is asked for is on 127.0.0.1, at the port that is named.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Runtime};
use tokio_rustls::TlsAcceptor;

use crate::far::HOST;

/// What the proxy does about a `CONNECT`.
#[derive(Clone, Default)]
pub enum Manner {
    /// Makes the way, or passes the request on.
    #[default]
    Serve,
    /// Answers this and closes.
    Say(Vec<u8>),
    /// Says nothing at all.
    Hang,
    /// Sends this, then that again and again. If that is empty, nothing more.
    Flood(Vec<u8>, Vec<u8>),
}

#[derive(Clone, Default)]
pub struct Options {
    /// Given for a proxy that is reached over TLS.
    pub tls: Option<Arc<ServerConfig>>,
    /// The `Proxy-Authorization` that it asks for.
    pub sign_in: Option<String>,
    pub manner: Manner,
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    live: AtomicUsize,
    /// The head of every request, as it arrived.
    heads: Mutex<Vec<String>>,
}

pub struct Proxy {
    pub port: u16,
    seen: Arc<Seen>,
    secure: bool,
    _runtime: Runtime,
}

impl Proxy {
    /// The setting that names it, with what stands before the host.
    pub fn url(&self, user: &str) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        format!("{scheme}://{user}{HOST}:{}", self.port)
    }

    pub fn heads(&self) -> Vec<String> {
        self.seen.heads.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    pub fn forget(&self) {
        self.seen.heads.lock().unwrap().clear();
    }

    /// Waits until the proxy has seen the end of every connection.
    pub fn quiet(&self) {
        let started = Instant::now();
        while self.seen.live.load(Ordering::SeqCst) > 0 {
            let waited = started.elapsed();
            assert!(waited < Duration::from_secs(5), "a socket is left");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

pub fn proxy(options: Options) -> Proxy {
    let runtime = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime.block_on(TcpListener::bind((HOST, 0))).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (seen, secure) = (Arc::new(Seen::default()), options.tls.is_some());
    let kept = Arc::clone(&seen);
    runtime.spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (seen, options) = (Arc::clone(&kept), options.clone());
            seen.connections.fetch_add(1, Ordering::SeqCst);
            seen.live.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                match options.tls.clone() {
                    Some(config) => {
                        if let Ok(stream) = TlsAcceptor::from(config).accept(socket).await {
                            attend(stream, options, &seen).await;
                        }
                    }
                    None => attend(socket, options, &seen).await,
                }
                seen.live.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Proxy {
        port,
        seen,
        secure,
        _runtime: runtime,
    }
}

async fn head(from: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(from.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

fn value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let lines = head.lines().filter_map(|line| line.split_once(':'));
    let mut named = lines.filter(|(found, _)| found.eq_ignore_ascii_case(name));
    named.next().map(|(_, value)| value.trim())
}

/// The connection to the port that `authority` names, on this machine.
async fn there(authority: &str) -> Option<TcpStream> {
    let port = authority.rsplit_once(':').map_or("80", |(_, port)| port);
    TcpStream::connect((HOST, port.parse::<u16>().ok()?))
        .await
        .ok()
}

const UNREACHED: &[u8] = b"HTTP/1.1 502 no\r\nContent-Length: 0\r\n\r\n";
const ASKS: &[u8] = b"HTTP/1.1 407 who proxy.internal.corp\r\nContent-Type: text/plain\r\n\
                      Content-Length: 19\r\n\r\nproxy.internal.corp";

async fn attend(
    mut client: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    options: Options,
    seen: &Seen,
) {
    let Some(first) = head(&mut client).await else {
        return;
    };
    seen.heads.lock().unwrap().push(first.clone());
    let allowed = |head: &str| {
        let sent = value(head, "proxy-authorization");
        options
            .sign_in
            .as_deref()
            .is_none_or(|wanted| sent == Some(wanted))
    };
    let mut ignored = [0; 1024];
    match &options.manner {
        Manner::Serve => {}
        Manner::Say(answer) => {
            let _ = client.write_all(answer).await;
            let _ = client.shutdown().await;
            while matches!(client.read(&mut ignored).await, Ok(1..)) {}
            return;
        }
        Manner::Hang => {
            while matches!(client.read(&mut ignored).await, Ok(1..)) {}
            return;
        }
        Manner::Flood(start, again) => {
            let _ = client.write_all(start).await;
            while !again.is_empty() && client.write_all(again).await.is_ok() {}
            let _ = client.flush().await;
            while matches!(client.read(&mut ignored).await, Ok(1..)) {}
            return;
        }
    }
    if !allowed(&first) {
        let _ = client.write_all(ASKS).await;
        let _ = client.flush().await;
        while matches!(client.read(&mut ignored).await, Ok(1..)) {}
        return;
    }
    let mut parts = first.split(' ');
    let (method, target) = (parts.next().unwrap(), parts.next().unwrap());
    if method == "CONNECT" {
        let Some(mut server) = there(target).await else {
            let _ = client.write_all(UNREACHED).await;
            return;
        };
        let _ = client.write_all(b"HTTP/1.1 200 ok\r\n\r\n").await;
        let _ = client.flush().await;
        // As proxies do: when either side ends, both are closed.
        let (mut answers, mut requests) = server.split();
        let (mut from, mut to) = tokio::io::split(client);
        tokio::select! {
            _ = tokio::io::copy(&mut from, &mut requests) => {}
            _ = tokio::io::copy(&mut answers, &mut to) => {
                let _ = to.shutdown().await;
            }
        }
        return;
    }
    let authority = |target: &str| {
        let rest = target
            .strip_prefix("http://")
            .expect("the whole address, to a proxy");
        rest.find('/')
            .map_or((rest, "/"), |at| rest.split_at(at))
            .0
            .to_owned()
    };
    let Some(server) = there(&authority(target)).await else {
        let _ = client.write_all(UNREACHED).await;
        return;
    };
    let (mut answers, mut requests) = server.into_split();
    let (mut from, mut to) = tokio::io::split(client);
    let forward = async {
        let mut request = first.clone();
        loop {
            // As a proxy passes it on: the path alone, and nothing that was for itself.
            let mut lines = request.split_inclusive("\r\n");
            let line = lines.next().unwrap();
            let target = line.split(' ').nth(1).unwrap();
            let whole = format!("http://{}", authority(target));
            let mut passed = line.replacen(&whole, "", 1);
            passed.extend(
                lines.filter(|line| !line.to_ascii_lowercase().starts_with("proxy-authorization")),
            );
            let length = value(&request, "content-length");
            let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
            from.read_exact(&mut body).await.ok()?;
            requests.write_all(passed.as_bytes()).await.ok()?;
            requests.write_all(&body).await.ok()?;
            request = head(&mut from).await?;
            seen.heads.lock().unwrap().push(request.clone());
            if !allowed(&request) {
                return None::<()>;
            }
        }
    };
    tokio::select! {
        _ = forward => {}
        _ = tokio::io::copy(&mut answers, &mut to) => {
            let _ = to.shutdown().await;
        }
    }
}
