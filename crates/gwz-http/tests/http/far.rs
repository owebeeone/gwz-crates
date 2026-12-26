//! HTTP servers in the test's own process, on loopback, with certificates made here.

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use gwz_connect::{CallContext, Cancel, Choice, Connector, Exchange, Failure, Service};
use gwz_git_url::{Address, Platform, parse};
use gwz_http::{Git, Http, Limits, Settings};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

pub const HOST: &str = "127.0.0.1";
const DAY: Duration = Duration::from_secs(24 * 3600);

/// A request as it arrived.
#[derive(Clone, Debug)]
pub struct Request {
    /// Method, target and version.
    pub line: String,
    /// The lines below that, as sent.
    pub head: String,
    pub body: Vec<u8>,
    /// Which connection it came over: the first that sends anything is 0.
    pub connection: usize,
}

impl Request {
    /// The value of the header `name`, which is written in lower case.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lines = self.head.lines().filter_map(|line| line.split_once(':'));
        let mut named = lines.filter(|(found, _)| found.eq_ignore_ascii_case(name));
        named.next().map(|(_, value)| value.trim())
    }
}

/// What the server does about a request, in order.
pub enum Act {
    Send(Vec<u8>),
    /// Send this again and again, until the client has gone.
    Flood(Vec<u8>),
    Pause(Duration),
    /// Nothing any more, until the client has gone.
    Hang,
    /// Drop the connection without a goodbye.
    Close,
}

/// An answer that is whole.
pub fn answer(status: u16, kind: &str, body: &[u8]) -> Act {
    let head = format!(
        "HTTP/1.1 {status} x\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    Act::Send([head.as_bytes(), body].concat())
}

/// The head of a list whose body follows in chunks.
pub fn head(kind: &str) -> Act {
    let head =
        format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nTransfer-Encoding: chunked\r\n\r\n");
    Act::Send(head.into_bytes())
}

pub fn chunk(data: &[u8]) -> Act {
    let size = format!("{:x}\r\n", data.len());
    Act::Send([size.as_bytes(), data, b"\r\n"].concat())
}

pub const LIST: &str = "application/x-git-upload-pack-advertisement";

/// A good answer to whatever is asked: `list` for a list, and for a transfer `got `
/// and the request.
pub fn good(request: &Request) -> Vec<Act> {
    match request.line.starts_with("GET ") {
        true if request.line.contains("service=git-receive-pack") => {
            vec![answer(200, &LIST.replace("upload", "receive"), b"list")]
        }
        true => vec![answer(200, LIST, b"list")],
        false => {
            let body = [b"got ", &request.body[..]].concat();
            vec![answer(200, &result_of(request), &body)]
        }
    }
}

/// The content type of the answer to `request`, a transfer.
pub fn result_of(request: &Request) -> String {
    let target = request.line.split(' ').nth(1).unwrap_or_default();
    let service = target.rsplit('/').next().unwrap_or_default();
    format!("application/x-{service}-result")
}

/// A server that does with each connection what `act` says. Returns its port and how
/// many connections it has taken.
pub fn raw(act: impl Fn(TcpStream) + Send + Sync + 'static) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    // So that what it does not read stays with the client.
    socket2::SockRef::from(&listener)
        .set_recv_buffer_size(8 * 1024)
        .unwrap();
    let (taken, act) = (Arc::new(AtomicUsize::new(0)), Arc::new(act));
    let count = Arc::clone(&taken);
    thread::spawn(move || {
        for socket in listener.incoming() {
            let (socket, act) = (socket.unwrap(), Arc::clone(&act));
            count.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || act(socket));
        }
    });
    (port, taken)
}

/// What the server has seen.
#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    pub live: AtomicUsize,
    pub most: AtomicUsize,
    /// Those over which a request came.
    conversations: AtomicUsize,
    pub requests: Mutex<Vec<Request>>,
    sockets: Mutex<Vec<TcpStream>>,
}

impl Seen {
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// Closes every connection from this side.
    pub fn hang_up(&self) {
        for socket in self.sockets.lock().unwrap().drain(..) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    /// Waits until the server has seen the end of every connection.
    pub fn quiet(&self) {
        let started = Instant::now();
        while self.live.load(Ordering::SeqCst) > 0 {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "a socket is left"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// How a server treats its connections.
#[derive(Clone)]
pub enum Mode {
    /// Answers requests, in the clear or encrypted.
    Plain,
    Tls(Arc<ServerConfig>),
    /// Says nothing at all.
    Mute,
}

pub struct Server {
    pub port: u16,
    pub seen: Arc<Seen>,
    secure: bool,
}

impl Server {
    pub fn address(&self, path: &str) -> Address {
        let scheme = if self.secure { "https" } else { "http" };
        address(&format!("{scheme}://{HOST}:{}/{path}", self.port))
    }
}

pub fn address(text: &str) -> Address {
    parse(text, Platform::Unix)
}

pub fn serve(mode: Mode, handler: impl Fn(&Request) -> Vec<Act> + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let secure = !matches!(mode, Mode::Plain);
    let (kept, handler) = (Arc::clone(&seen), Arc::new(handler));
    thread::spawn(move || {
        for socket in listener.incoming() {
            let socket = socket.unwrap();
            let (seen, handler, mode) = (Arc::clone(&kept), Arc::clone(&handler), mode.clone());
            seen.connections.fetch_add(1, Ordering::SeqCst);
            let live = seen.live.fetch_add(1, Ordering::SeqCst) + 1;
            seen.most.fetch_max(live, Ordering::SeqCst);
            seen.sockets
                .lock()
                .unwrap()
                .push(socket.try_clone().unwrap());
            let ended = socket.try_clone().unwrap();
            thread::spawn(move || {
                attend(socket, mode, &seen, &*handler);
                // There are other handles of it, so dropping it would not close it.
                let _ = ended.shutdown(Shutdown::Both);
                seen.live.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Server { port, seen, secure }
}

fn attend(mut socket: TcpStream, mode: Mode, seen: &Seen, handler: &dyn Fn(&Request) -> Vec<Act>) {
    match mode {
        Mode::Mute => drain(&mut socket),
        Mode::Plain => converse(socket, seen, handler),
        Mode::Tls(config) => {
            let session = ServerConnection::new(config).unwrap();
            converse(StreamOwned::new(session, socket), seen, handler);
        }
    }
}

/// Reads until the client has gone.
fn drain(stream: &mut impl Read) {
    let mut ignored = [0; 4096];
    while matches!(stream.read(&mut ignored), Ok(1..)) {}
}

fn converse(mut stream: impl Read + Write, seen: &Seen, handler: &dyn Fn(&Request) -> Vec<Act>) {
    let connection = seen.conversations.fetch_add(1, Ordering::SeqCst);
    while let Ok(mut request) = take(&mut stream) {
        request.connection = connection;
        seen.requests.lock().unwrap().push(request.clone());
        for act in handler(&request) {
            match act {
                Act::Send(data) => {
                    if stream
                        .write_all(&data)
                        .and_then(|()| stream.flush())
                        .is_err()
                    {
                        return;
                    }
                }
                Act::Flood(data) => {
                    while stream.write_all(&data).is_ok() {}
                    return;
                }
                Act::Pause(time) => thread::sleep(time),
                Act::Hang => return drain(&mut stream),
                Act::Close => return,
            }
        }
    }
}

fn take(stream: &mut impl Read) -> io::Result<Request> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let (line, head) = head.split_once("\r\n").unwrap();
    let mut request = Request {
        line: line.to_owned(),
        head: head.to_owned(),
        body: Vec::new(),
        connection: 0,
    };
    if request.header("transfer-encoding") == Some("chunked") {
        request.body = chunks(stream)?;
        return Ok(request);
    }
    let length = request.header("content-length");
    request.body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
    stream.read_exact(&mut request.body)?;
    Ok(request)
}

/// A folder for one test's files, removed when dropped.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new(name: &str) -> Self {
        let name = format!("gwz-http-{name}-{}", std::process::id());
        // Tests may use one name at the same time, and each deletes its folder.
        for number in 0.. {
            let path = std::env::temp_dir().join(format!("{name}-{number}"));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) => assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error}"),
            }
        }
        unreachable!("there is always another number")
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path
    }
}

#[test]
fn a_folder_belongs_to_one_test_whatever_its_name() {
    let (one, other) = (Folder::new("same"), Folder::new("same"));
    let file = one.write("file", "text");
    drop(other);
    assert!(file.exists());
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A certificate and its key.
pub struct Held {
    pub cert: Certificate,
    pub key: KeyPair,
}

impl Held {
    /// What a server that shows it does.
    pub fn server(&self) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.cert.der().clone()], key);
        Arc::new(config.unwrap())
    }
}

/// For `names`, valid from `from` days from now to `to` days from now.
fn params(names: &[&str], from: i64, to: i64) -> CertificateParams {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = CertificateParams::new(names).unwrap();
    let at = |days: i64| {
        let span = DAY * days.unsigned_abs() as u32;
        match days < 0 {
            true => SystemTime::now() - span,
            false => SystemTime::now() + span,
        }
    };
    (params.not_before, params.not_after) = (at(from).into(), at(to).into());
    params
}

/// An authority of its own.
pub fn authority(name: &str) -> Held {
    let mut params = params(&[], -20, 300);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Held { cert, key }
}

/// A server's certificate from `issuer`.
pub fn issued(issuer: &Held, name: &str, from: i64, to: i64) -> Held {
    let mut params = params(&[name], from, to);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    Held { cert, key }
}

/// A server's certificate from `issuer` for several names.
pub fn issued_for(issuer: &Held, names: &[&str]) -> Held {
    let mut params = params(names, -1, 100);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &issuer.cert, &issuer.key).unwrap();
    Held { cert, key }
}

/// A server's certificate that signs itself and says that it is an authority's, as
/// `openssl req -x509` makes it by default, which gives it no purpose either.
pub fn self_signed(name: &str, from: i64, to: i64, purpose: bool) -> Held {
    let mut params = params(&[name], from, to);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    if purpose {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    }
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Held { cert, key }
}

/// One that signs itself and has its host in the common name alone.
pub fn without_alternative_name(name: &str) -> Held {
    let mut params = params(&[], -1, 100);
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Held { cert, key }
}

/// A certificate for `name` with what is said here, signed by `by` or by itself.
pub fn made(name: &str, ca: IsCa, purpose: &[ExtendedKeyUsagePurpose], by: Option<&Held>) -> Held {
    let mut params = params(&[name], -1, 100);
    params.is_ca = ca;
    params.extended_key_usages = purpose.to_vec();
    params.distinguished_name.push(DnType::CommonName, name);
    let key = KeyPair::generate().unwrap();
    let cert = match by {
        Some(by) => params.signed_by(&key, &by.cert, &by.key),
        None => params.self_signed(&key),
    };
    Held {
        cert: cert.unwrap(),
        key,
    }
}

/// An authority, its file and a server of 127.0.0.1 that it vouches for.
pub struct Trusted {
    pub folder: Folder,
    pub file: PathBuf,
    pub server: Arc<ServerConfig>,
}

pub fn trusted(name: &str) -> Trusted {
    let folder = Folder::new(name);
    let ca = authority("the test's authority");
    let file = folder.write("ca.pem", &ca.cert.pem());
    let server = issued(&ca, HOST, -1, 100).server();
    Trusted {
        folder,
        file,
        server,
    }
}

pub fn settings(file: Option<&PathBuf>, limits: Limits) -> Settings {
    Settings {
        version: "test".to_owned(),
        git_ssl_cainfo: file.cloned(),
        ssl_cert_file: None,
        ssl_cert_dir: None,
        proxies: Default::default(),
        limits,
        git: Git::default(),
    }
}

pub fn connector(file: Option<&PathBuf>) -> Http {
    Http::new(settings(file, Limits::default()))
}

/// For calls that should succeed. The limit only stops a hang.
pub fn context() -> CallContext {
    CallContext::new(
        Cancel::new(),
        Some(Instant::now() + Duration::from_secs(20)),
    )
}

pub fn open(
    connector: &Http,
    address: &Address,
    service: Service,
) -> Result<Box<dyn Exchange>, Failure> {
    connector.open(&context(), address, service, &Choice::default())
}

pub fn read_all(exchange: &mut dyn Exchange) -> Result<Vec<u8>, Failure> {
    let (mut all, mut some) = (Vec::new(), [0; 7000]);
    loop {
        match exchange.read(&context(), &mut some)? {
            0 => return Ok(all),
            count => all.extend_from_slice(&some[..count]),
        }
    }
}

/// One whole list: the failure, or what arrived.
pub fn list(connector: &Http, address: &Address) -> Result<Vec<u8>, Failure> {
    let mut exchange = open(connector, address, Service::UploadPackList)?;
    let all = read_all(&mut *exchange)?;
    exchange.finish(&context())?;
    Ok(all)
}

/// A body sent in chunks; an error if it does not come to its end.
fn chunks(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            line.push(byte[0]);
        }
        let size = String::from_utf8_lossy(&line);
        let size = usize::from_str_radix(size.trim(), 16).map_err(io::Error::other)?;
        let start = body.len();
        body.resize(start + size + 2, 0);
        stream.read_exact(&mut body[start..])?;
        body.truncate(start + size);
        if size == 0 {
            return Ok(body);
        }
    }
}
