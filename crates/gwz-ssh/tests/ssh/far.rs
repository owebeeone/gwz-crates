//! SSH servers in the test's own process, on loopback, with keys made up here.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::net::Shutdown;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Service,
};
use gwz_connect_testkit::Step;
use gwz_git_url::{Address, Platform, parse};
use gwz_ssh::{AgentPlace, Limits, Settings, Ssh};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{PrivateKey, PublicKey, PublicKeyBase64};
use russh::server::{
    Auth, Config, Handle, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey, run_stream,
};
use russh::{Channel, ChannelId, ChannelMsg, Disconnect, MethodKind, MethodSet, Preferred, SshId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

#[path = "../../../gwz-credentials/tests/stand_in/mod.rs"]
pub mod stand_in;

use stand_in::{Held, Mood, StandIn, key};

pub const HOST: &str = "127.0.0.1";
/// The numbers of the keys that a server has, that it should have, and that the user has.
const OTHER_HOST: u8 = 101;
pub const RIGHT_HOST: u8 = 100;
const USER: u8 = 1;

/// Where a server stops being a good one.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum At {
    Accept,
    Greeting,
    SignIn,
    Channel,
    Exec,
    Never,
}

/// What it does there instead.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Act {
    Hang,
    Lose,
    /// End it before saying hello, as `sshd` does beyond its `MaxStartups`.
    Full,
    /// Say hello, and then nothing that makes sense.
    Babble,
    Refuse,
    /// Take the key, and leave while the user's agent is asked to sign: just so, or with
    /// a goodbye.
    Desert,
    DesertPolitely,
    /// Say goodbye, for too many connections or as `sshd` does after too many keys.
    Busy,
    Goodbye,
}

/// How a server treats one connection.
pub struct Conduct {
    pub at: At,
    pub act: Act,
    pub host_key: u8,
    /// Instead of the key of that number.
    pub host: Option<PrivateKey>,
    /// Instead of asking the script.
    pub steps: Option<Vec<Step>>,
    /// Which service of a connection is the first that this is about.
    pub from: usize,
    /// All that the server knows, if not everything.
    pub knows: Option<Preferred>,
    /// What it calls itself.
    pub name: &'static str,
    /// What it says to people before it ends a service, and how that ends.
    pub words: &'static str,
    pub status: u32,
    /// The numbers of the keys that it takes, if not every key. It wants as many of them
    /// as `keys` says.
    pub takes: Option<Vec<u8>>,
    pub keys: usize,
    /// The password that it takes. Without one it takes no passwords.
    pub password: Option<&'static str>,
    /// It takes nothing but that.
    pub keyless: bool,
    /// Time before each answer in the sign-in.
    pub slow: Duration,
    /// Time before it takes what has come of a request, which is as much as its window,
    /// and between two words of those that it says in a pause.
    pub drip: Duration,
}

impl Conduct {
    pub fn new(at: At, act: Act) -> Self {
        Self {
            at,
            act,
            host_key: RIGHT_HOST,
            host: None,
            steps: None,
            from: 1,
            knows: None,
            name: "SSH-2.0-far",
            words: "",
            status: 0,
            takes: None,
            keys: 1,
            password: None,
            keyless: false,
            slow: Duration::ZERO,
            drip: Duration::ZERO,
        }
    }
}

type Script = dyn Fn(&Address, Service) -> Vec<Step> + Send + Sync;

/// What the servers have seen.
#[derive(Default)]
pub struct Seen {
    /// Requests that told anything about the user.
    pub sign_ins: AtomicUsize,
    pub connections: AtomicUsize,
    /// Connections that are still open.
    pub live: AtomicUsize,
    /// The most there were at one time.
    pub most: AtomicUsize,
    lines: Mutex<Vec<Arc<Line>>>,
    pub users: Mutex<Vec<String>>,
    /// The keys that were offered, in base 64.
    offers: Mutex<Vec<String>>,
    pub passwords: Mutex<Vec<String>>,
    pub commands: Mutex<Vec<String>>,
}

/// All of it: a home, an agent and servers, each on a port of its own.
pub struct Far {
    runtime: Runtime,
    pub folder: PathBuf,
    pub agent: StandIn,
    pub seen: Arc<Seen>,
    script: Arc<Script>,
}

impl Far {
    pub fn new(
        name: &str,
        mood: Mood,
        script: impl Fn(&Address, Service) -> Vec<Step> + Send + Sync + 'static,
    ) -> Self {
        Self::holding(name, vec![key(USER).into()], mood, script)
    }

    /// With these keys in the agent.
    pub fn holding(
        name: &str,
        keys: Vec<Held>,
        mood: Mood,
        script: impl Fn(&Address, Service) -> Vec<Step> + Send + Sync + 'static,
    ) -> Self {
        let runtime = Runtime::new().unwrap();
        // A home whose name no single code page of Windows can write.
        let name = format!("gwz-ssh-{}-\u{e9}\u{65e5}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir_all(folder.join(".ssh")).unwrap();
        let agent = {
            let _inside = runtime.enter();
            stand_in::start(&folder, keys, mood)
        };
        let far = Self {
            runtime,
            folder,
            agent,
            seen: Arc::default(),
            script: Arc::new(script),
        };
        far.know(&format!("{HOST} {}\n", public(RIGHT_HOST)));
        far
    }

    /// Writes the file of host keys.
    pub fn know(&self, lines: &str) {
        std::fs::write(self.folder.join(".ssh/known_hosts"), lines).unwrap();
    }

    pub fn settings(&self) -> Settings {
        Settings {
            home: self.folder.clone(),
            agent: AgentPlace::Only(self.agent.place.clone()),
            git: None,
            limits: Limits {
                silence: None,
                ..Limits::default()
            },
        }
    }

    /// The numbers of the keys that were offered since the last look.
    pub fn offers(&self) -> Vec<u8> {
        let offers = std::mem::take(&mut *self.seen.offers.lock().unwrap());
        let number = |offer: &String| (0..100).find(|number| public(*number).ends_with(offer));
        offers.iter().map(|offer| number(offer).unwrap()).collect()
    }

    /// Writes the key as a file, or its public half if the name says so.
    pub fn key_file(&self, name: &str, number: u8) -> PathBuf {
        let (path, key) = (self.folder.join(name), key(number));
        let text = match name.ends_with(".pub") {
            true => key.public_key().to_openssh().unwrap(),
            false => key.to_openssh(LineEnding::LF).unwrap().to_string(),
        };
        std::fs::write(&path, text).unwrap();
        path
    }

    /// Puts a `git` into the home that has this answer to `credential fill`, or none.
    pub fn git(&self, reply: Option<&str>) -> PathBuf {
        let mut from = std::env::current_exe().unwrap();
        from.pop();
        from.pop();
        from.push("examples");
        from.push(format!("git-stand-in{}", std::env::consts::EXE_SUFFIX));
        let git = self.folder.join("git.exe");
        // macOS starts no program whose file was written over.
        let _ = std::fs::remove_file(&git);
        std::fs::copy(from, &git).unwrap();
        let _ = std::fs::remove_file(self.folder.join("git.reply"));
        if let Some(reply) = reply {
            std::fs::write(self.folder.join("git.reply"), reply).unwrap();
        }
        git
    }

    /// What that `git` was asked since the last look.
    pub fn questions(&self) -> String {
        let log = self.folder.join("git.log");
        let questions = std::fs::read_to_string(&log).unwrap_or_default();
        if questions.ends_with('\n') {
            std::fs::remove_file(log).unwrap();
        }
        questions
    }

    pub fn connector(&self) -> Ssh {
        Ssh::new(self.settings())
    }

    /// Every server ends every connection.
    pub fn hang_up(&self) {
        for line in self.seen.lines.lock().unwrap().drain(..) {
            line.lose();
        }
    }

    /// Starts a server, and gives its port.
    pub fn serve(&self, conduct: impl Fn() -> Conduct + Send + 'static) -> u16 {
        let listener = self.runtime.block_on(TcpListener::bind((HOST, 0))).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, script) = (Arc::clone(&self.seen), Arc::clone(&self.script));
        self.runtime.spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                seen.connections.fetch_add(1, Ordering::SeqCst);
                let live = seen.live.fetch_add(1, Ordering::SeqCst) + 1;
                seen.most.fetch_max(live, Ordering::SeqCst);
                let (seen, script, conduct) = (Arc::clone(&seen), Arc::clone(&script), conduct());
                tokio::spawn(async move {
                    attend(socket, conduct, script, Arc::clone(&seen)).await;
                    seen.live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        port
    }

    /// A server that stops being a good one at some point.
    pub fn stops(&self, at: At, act: Act) -> u16 {
        self.serve(move || Conduct::new(at, act))
    }

    pub fn block_on<T>(&self, work: impl Future<Output = T>) -> T {
        self.runtime.block_on(work)
    }
}

impl Drop for Far {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// The servers of a contract test: one for each scene, all on one host.
pub struct Scenes<'a>(&'a Far, Mutex<BTreeMap<String, u16>>);

impl<'a> Scenes<'a> {
    pub fn new(far: &'a Far) -> Self {
        Self(far, Mutex::default())
    }

    pub fn address(&self, scene: &str) -> Address {
        let mut ports = self.1.lock().unwrap();
        let port = ports.entry(scene.to_owned()).or_insert_with(|| {
            if scene == "fail-unreachable" {
                // Taken and given back, so that nothing listens there.
                let listener = std::net::TcpListener::bind((HOST, 0)).unwrap();
                return listener.local_addr().unwrap().port();
            }
            let (script, scene) = (Arc::clone(&self.0.script), scene.to_owned());
            self.0.serve(move || stage(&*script, &scene))
        });
        address(*port, &format!("/kit/{scene}"))
    }
}

/// Asks the script at once if its scene ends before the service starts.
fn stage(script: &Script, scene: &str) -> Conduct {
    if !scene.starts_with("fail-") && !["hang-open", "lose-open"].contains(&scene) {
        return Conduct::new(At::Never, Act::Hang);
    }
    let steps = script(&address(1, &format!("/{scene}")), Service::UploadPackList);
    let (at, act) = match steps.first().unwrap() {
        Step::Hang => (At::Exec, Act::Hang),
        Step::Fail(kind) => match kind {
            FailureKind::TimedOut => (At::Accept, Act::Hang),
            FailureKind::ConnectionLost => (At::SignIn, Act::Lose),
            FailureKind::Protocol => (At::Accept, Act::Babble),
            FailureKind::Busy => (At::SignIn, Act::Busy),
            FailureKind::SignInRefused => (At::SignIn, Act::Refuse),
            FailureKind::ServerRefused => (At::Exec, Act::Refuse),
            FailureKind::ServerIdentity => (At::Never, Act::Hang),
            kind => panic!("{kind:?}"),
        },
        _ => (At::Never, Act::Hang),
    };
    let host_key = match scene {
        "fail-server-identity" => OTHER_HOST,
        _ => RIGHT_HOST,
    };
    Conduct {
        at,
        act,
        host_key,
        steps: Some(steps),
        ..Conduct::new(at, act)
    }
}

/// The two words that tell a public key.
pub fn public(number: u8) -> String {
    let key = key(number);
    format!("ssh-ed25519 {}", key.public_key().public_key_base64())
}

pub fn address(port: u16, path: &str) -> Address {
    parse(&format!("ssh://me@{HOST}:{port}{path}"), Platform::Unix)
}

pub fn context() -> CallContext {
    CallContext::new(
        Cancel::new(),
        Some(Instant::now() + Duration::from_secs(10)),
    )
}

/// Opens a fetch, with room for one connection at a time.
pub fn open(
    connector: &Ssh,
    context: &CallContext,
    address: &Address,
) -> Result<Box<dyn Exchange>, Failure> {
    let choice = Choice {
        per_host: NonZeroUsize::new(1),
        ..Choice::default()
    };
    connector.open(context, address, Service::UploadPackList, &choice)
}

/// Gives the failure of an open, which must fail.
pub fn fails(connector: &Ssh, address: &Address) -> Failure {
    let opened = open(connector, &context(), address);
    opened.map(drop).expect_err("it opened")
}

async fn attend(mut socket: TcpStream, mut conduct: Conduct, script: Arc<Script>, seen: Arc<Seen>) {
    let _ = socket.set_nodelay(true);
    match (conduct.at, conduct.act) {
        (At::Accept, Act::Lose) => return,
        (At::Accept, Act::Full) => {
            let _ = socket.write_all(b"Exceeded MaxStartups\r\n").await;
            return;
        }
        (At::Accept, Act::Babble) => {
            let _ = socket
                .write_all(b"SSH-2.0-far\r\nand then no SSH at all")
                .await;
        }
        (At::Greeting, _) => {
            let _ = socket.write_all(b"SSH-2.0-far\r\n").await;
        }
        _ => {}
    }
    if [At::Accept, At::Greeting].contains(&conduct.at) {
        while conduct.act != Act::Lose && socket.read(&mut [0; 4096]).await.is_ok_and(|n| n > 0) {}
        return;
    }
    let socket = socket.into_std().unwrap();
    let line = Arc::new(Line {
        socket: socket.try_clone().unwrap(),
        handle: OnceLock::new(),
    });
    seen.lines.lock().unwrap().push(Arc::clone(&line));
    let mut config = Config::default();
    config.keys = vec![conduct.host.take().unwrap_or_else(|| key(conduct.host_key))];
    config.auth_rejection_time = Duration::ZERO;
    config.server_id = SshId::Standard(conduct.name.into());
    config.preferred = conduct.knows.take().unwrap_or_default();
    config.methods = MethodSet::empty();
    if !conduct.keyless {
        config.methods.push(MethodKind::PublicKey);
    }
    if conduct.password.is_some() {
        config.methods.push(MethodKind::Password);
    }
    let guest = Guest {
        steps: conduct.steps.take(),
        conduct,
        script,
        seen,
        line: Arc::clone(&line),
        channel: None,
        services: 0,
        proved: Vec::new(),
    };
    let socket = TcpStream::from_std(socket).unwrap();
    if let Ok(session) = run_stream(Arc::new(config), socket, guest).await {
        let _ = line.handle.set(session.handle());
        let _ = session.await;
    }
}

/// A connection from the outside.
struct Line {
    socket: std::net::TcpStream,
    handle: OnceLock<Handle>,
}

impl Line {
    fn lose(&self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }

    async fn say_goodbye(&self, reason: Disconnect) {
        while self.handle.get().is_none() {
            tokio::task::yield_now().await;
        }
        let handle = self.handle.get().unwrap();
        let _ = handle
            .disconnect(reason, String::new(), String::new())
            .await;
    }
}

struct Guest {
    conduct: Conduct,
    steps: Option<Vec<Step>>,
    script: Arc<Script>,
    seen: Arc<Seen>,
    line: Arc<Line>,
    channel: Option<Channel<Msg>>,
    services: usize,
    /// The keys that it has accepted, where it wants several.
    proved: Vec<PublicKey>,
}

impl Guest {
    /// Returns if the server is to be a good one here, or to refuse.
    async fn reach(&mut self, at: At) -> bool {
        let early = [At::Channel, At::Exec].contains(&at) && self.services < self.conduct.from;
        if self.conduct.at != at || early {
            return true;
        }
        match self.conduct.act {
            Act::Refuse => return false,
            Act::Hang | Act::Babble => {
                // The library does not look at the socket while it waits for this.
                let mut socket = &self.line.socket;
                while match socket.read(&mut [0; 4096]) {
                    Ok(read) => read > 0,
                    Err(error) => error.kind() == ErrorKind::WouldBlock,
                } {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                return false;
            }
            Act::Lose | Act::Full => self.line.lose(),
            act @ (Act::Desert | Act::DesertPolitely) => {
                let line = Arc::clone(&self.line);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    if act == Act::DesertPolitely {
                        line.say_goodbye(Disconnect::ByApplication).await;
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    line.lose();
                });
                return true;
            }
            act @ (Act::Busy | Act::Goodbye) => {
                let reason = match act {
                    Act::Busy => Disconnect::TooManyConnections,
                    _ => Disconnect::ProtocolError,
                };
                // In the queue before the answer, so that the session sends it once this
                // returns: after a key was welcomed, and before the signature made with it
                // arrives. Later the sign-in would have succeeded.
                self.line.say_goodbye(reason).await;
                return true;
            }
        }
        std::future::pending().await
    }

    async fn sign_in(&mut self, user: &str) -> Result<Auth, russh::Error> {
        self.seen.sign_ins.fetch_add(1, Ordering::SeqCst);
        self.seen.users.lock().unwrap().push(user.to_owned());
        tokio::time::sleep(self.conduct.slow).await;
        Ok(match self.reach(At::SignIn).await {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }
}

impl Handler for Guest {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, russh::Error> {
        self.sign_in(user).await?;
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, russh::Error> {
        let offered = offer.public_key.public_key_base64();
        let taken = self.conduct.takes.as_ref();
        let known = |taken: &Vec<u8>| taken.iter().any(|key| public(*key).ends_with(&offered));
        let known = !self.conduct.keyless && taken.is_none_or(known);
        self.seen.offers.lock().unwrap().push(offered);
        Ok(match self.sign_in(user).await? {
            Auth::Accept if known => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_password(&mut self, user: &str, word: &str) -> Result<Auth, russh::Error> {
        self.seen.passwords.lock().unwrap().push(word.to_owned());
        Ok(match self.sign_in(user).await? {
            Auth::Accept if self.conduct.password == Some(word) => Auth::Accept,
            // As `sshd` does: it may be tried again.
            _ if self.conduct.keyless => Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: false,
            },
            _ => Auth::reject(),
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        self.proved.push(key.public_key.clone());
        Ok(match self.sign_in(user).await? {
            Auth::Accept if self.proved.len() < self.conduct.keys => Auth::Reject {
                proceed_with_methods: None,
                partial_success: true,
            },
            auth => auth,
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.services += 1;
        match self.reach(At::Channel).await {
            true => reply.accept().await,
            false => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await
            }
        }
        self.channel = Some(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        line: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if !self.reach(At::Exec).await {
            return session.channel_failure(id);
        }
        let line = String::from_utf8(line.to_vec()).unwrap();
        self.seen.commands.lock().unwrap().push(line.clone());
        let (program, path) = line.split_once(' ').unwrap();
        let service = match program {
            "git-upload-pack" => Service::UploadPackList,
            _ => Service::ReceivePackList,
        };
        let script = &self.script;
        let steps = self
            .steps
            .take()
            .unwrap_or_else(|| script(&address(1, path.trim_matches('\'')), service));
        session.channel_success(id)?;
        let channel = self.channel.take().unwrap();
        let (words, status, drip) = (self.conduct.words, self.conduct.status, self.conduct.drip);
        let line = Arc::clone(&self.line);
        tokio::spawn(play(steps, channel, line, words, status, drip));
        Ok(())
    }
}

/// Does what is left of a script once the service has started.
async fn play(
    steps: Vec<Step>,
    mut channel: Channel<Msg>,
    line: Arc<Line>,
    words: &str,
    mut status: u32,
    drip: Duration,
) {
    let mut request = Vec::new();
    for step in steps {
        match step {
            Step::Open => {}
            Step::Pause(time) if drip.is_zero() => tokio::time::sleep(time).await,
            Step::Pause(time) => {
                for _ in 0..time.div_duration_f32(drip) as u32 {
                    tokio::time::sleep(drip).await;
                    let _ = channel.extended_data_bytes(1, ".").await;
                }
            }
            Step::Take => {
                request.clear();
                while !request.ends_with(b"0000") {
                    tokio::time::sleep(drip).await;
                    match channel.wait().await {
                        Some(ChannelMsg::Data { data }) => request.extend(data),
                        // Like Git's programs, which then have nothing left to do.
                        Some(ChannelMsg::Eof) => {
                            let _ = channel.close().await;
                            return;
                        }
                        Some(_) => {}
                        None => return,
                    }
                }
            }
            Step::Answer(bytes) => drop(channel.data_bytes(bytes).await),
            Step::Reply(reply) => drop(channel.data_bytes(reply(&request)).await),
            Step::Hang | Step::Fail(FailureKind::TimedOut) => std::future::pending().await,
            Step::Fail(FailureKind::ServerRefused) => status = 128,
            Step::Fail(kind) => {
                // Time to send what was said before.
                tokio::time::sleep(Duration::from_millis(50)).await;
                match kind {
                    FailureKind::Busy => line.say_goodbye(Disconnect::TooManyConnections).await,
                    FailureKind::Protocol => line.say_goodbye(Disconnect::ProtocolError).await,
                    _ => line.lose(),
                }
                return;
            }
        }
    }
    if !words.is_empty() {
        let _ = channel.extended_data_bytes(1, words.to_owned()).await;
    }
    let _ = channel.exit_status(status).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}
