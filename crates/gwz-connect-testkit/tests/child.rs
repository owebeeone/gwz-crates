//! The contract holds through a child process, over its stdin and stdout.
//!
//! The framing here only shows that the seam can cross a process. It is made
//! for this test and nothing else may use it.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report,
    Service, Shape,
};
use gwz_connect_testkit::{Fake, contract, far_end};
use gwz_git_url::{Address, Platform, parse};

const KINDS: [FailureKind; 11] = [
    FailureKind::Unreachable,
    FailureKind::TimedOut,
    FailureKind::ConnectionLost,
    FailureKind::SignInRefused,
    FailureKind::ProxyRefused,
    FailureKind::BadSetting,
    FailureKind::ServerIdentity,
    FailureKind::ServerRefused,
    FailureKind::Protocol,
    FailureKind::Cancelled,
    FailureKind::Busy,
];
const SERVICES: [Service; 4] = [
    Service::UploadPackList,
    Service::UploadPack,
    Service::ReceivePackList,
    Service::ReceivePack,
];
const IDENTITIES: [Option<IdentityKind>; 6] = [
    None,
    Some(IdentityKind::Agent),
    Some(IdentityKind::KeyFile),
    Some(IdentityKind::Password),
    Some(IdentityKind::Helper),
    Some(IdentityKind::Session),
];
// The first byte of a message to the child.
const OPEN: u8 = 0;
const READ: u8 = 1;
const WRITE: u8 = 2;
const FINISH: u8 = 3;
/// Ends an exchange: cancelled, out of time or dropped.
const STOP: u8 = 4;
const REPORT: usize = 1 + 4 + 1 + 4 * 8;

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("child-conversation") => serve(Shape::Conversation),
        Some("child-requests") => serve(Shape::Requests),
        _ => {
            for (shape, name) in [
                (Shape::Conversation, "child-conversation"),
                (Shape::Requests, "child-requests"),
            ] {
                let address =
                    |scene: &str| parse(&format!("ssh://h.invalid/kit/{scene}"), Platform::Unix);
                let key = Some(Path::new("key"));
                contract(&Through::start(shape, name), &address, key);
                println!("the contract holds through {name}");
            }
        }
    }
}

/// A frame: the exchange, the length, the message.
fn send(to: &Mutex<impl Write>, id: u32, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len()).expect("short");
    let frame = [&id.to_le_bytes(), &length.to_le_bytes(), message].concat();
    let mut to = to.lock().expect("lock");
    to.write_all(&frame)?;
    to.flush()
}

fn receive(from: &mut impl Read) -> io::Result<(u32, Vec<u8>)> {
    let mut head = [0; 8];
    from.read_exact(&mut head)?;
    let mut message = vec![0; number(&head[4..]) as usize];
    from.read_exact(&mut message)?;
    Ok((number(&head), message))
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("four bytes"))
}

fn index<T: PartialEq>(all: &[T], one: &T) -> u8 {
    let found = all.iter().position(|each| each == one).expect("listed");
    u8::try_from(found).expect("short")
}

fn pack(report: &Report) -> Vec<u8> {
    let mut bytes = vec![u8::from(report.reused)];
    bytes.extend(report.attempts.to_le_bytes());
    bytes.push(index(&IDENTITIES, &report.identity));
    for time in [
        report.waiting,
        report.connecting,
        report.signing_in,
        report.transferring,
    ] {
        bytes.extend((time.as_nanos() as u64).to_le_bytes());
    }
    bytes
}

fn unpack(bytes: &[u8]) -> Report {
    let time = |at: usize| {
        let nanos = bytes[6 + at * 8..][..8].try_into().expect("eight bytes");
        Duration::from_nanos(u64::from_le_bytes(nanos))
    };
    Report {
        reused: bytes[0] == 1,
        attempts: number(&bytes[1..]),
        identity: IDENTITIES[usize::from(bytes[5])],
        waiting: time(0),
        connecting: time(1),
        signing_in: time(2),
        transferring: time(3),
    }
}

// The child: a fake, one thread for each exchange.

fn serve(shape: Shape) {
    let fake = Arc::new(Fake::new(shape, far_end(shape)));
    let to = Arc::new(Mutex::new(io::stdout()));
    let mut from = io::stdin().lock();
    let mut exchanges: HashMap<u32, (Sender<Vec<u8>>, Cancel)> = HashMap::new();
    while let Ok((id, message)) = receive(&mut from) {
        if message[0] == STOP {
            if let Some((_, cancel)) = exchanges.remove(&id) {
                cancel.cancel();
            }
            continue;
        }
        let (work, _) = exchanges.entry(id).or_insert_with(|| {
            let (work, orders) = channel();
            let cancel = Cancel::new();
            let context = CallContext::new(cancel.clone(), None);
            let (fake, to) = (Arc::clone(&fake), Arc::clone(&to));
            thread::spawn(move || work_on(&fake, &context, &orders, &to, id));
            (work, cancel)
        });
        // A worker whose open failed is gone; its parent asks no more.
        let _ = work.send(message);
    }
}

fn work_on(
    fake: &Fake,
    context: &CallContext,
    orders: &Receiver<Vec<u8>>,
    to: &Mutex<io::Stdout>,
    id: u32,
) {
    let mut exchange: Option<Box<dyn Exchange>> = None;
    for message in orders {
        let (order, body) = (message[0], &message[1..]);
        let result = match exchange.as_mut() {
            None => open(fake, context, body).map(|opened| {
                exchange = Some(opened);
                Vec::new()
            }),
            Some(exchange) => match order {
                READ => {
                    let mut buffer = vec![0; number(body) as usize];
                    exchange.read(context, &mut buffer).map(|count| {
                        buffer.truncate(count);
                        buffer
                    })
                }
                WRITE => exchange.write(context, body).map(|()| Vec::new()),
                _ => exchange.finish(context).map(|()| Vec::new()),
            },
        };
        let report = match (&exchange, &result) {
            (Some(exchange), _) => exchange.report(),
            (None, Err(failure)) => failure.report().cloned().unwrap_or_default(),
            (None, Ok(_)) => Report::default(),
        };
        let (status, body) = match result {
            Ok(body) => (0, body),
            Err(failure) => (1 + index(&KINDS, &failure.kind()), Vec::new()),
        };
        let answer = [vec![status], pack(&report), body].concat();
        if send(to, id, &answer).is_err() {
            return;
        }
    }
}

fn open(fake: &Fake, context: &CallContext, body: &[u8]) -> Result<Box<dyn Exchange>, Failure> {
    let limit = std::num::NonZeroUsize::new(number(&body[1..]) as usize);
    let text = std::str::from_utf8(&body[5..]).expect("a key and an address");
    let (key, text) = text.split_once('\n').expect("two lines");
    let choice = Choice {
        identity: (!key.is_empty()).then(|| key.into()),
        per_host: limit,
        ..Choice::default()
    };
    let address = parse(text, Platform::Unix);
    fake.open(context, &address, SERVICES[usize::from(body[0])], &choice)
}

// The parent: a connector that knows nothing but the frames.

type Waiting = Arc<Mutex<HashMap<u32, Sender<Option<Vec<u8>>>>>>;

struct Through {
    shape: Shape,
    child: Child,
    to: Arc<Mutex<ChildStdin>>,
    waiting: Waiting,
    next: AtomicU32,
}

impl Through {
    fn start(shape: Shape, name: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().expect("own path"))
            .arg(name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the child starts");
        let to = Arc::new(Mutex::new(child.stdin.take().expect("stdin")));
        let mut from = child.stdout.take().expect("stdout");
        let waiting = Waiting::default();
        let answers = Arc::clone(&waiting);
        thread::spawn(move || {
            while let Ok((id, answer)) = receive(&mut from) {
                if let Some(call) = answers.lock().expect("lock").get(&id) {
                    let _ = call.send(Some(answer));
                }
            }
            for call in answers.lock().expect("lock").values() {
                let _ = call.send(None);
            }
        });
        Self {
            shape,
            child,
            to,
            waiting,
            next: AtomicU32::new(0),
        }
    }
}

impl Drop for Through {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Connector for Through {
    fn shape(&self, address: &Address) -> Option<Shape> {
        address.host().map(|_| self.shape)
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (wake, answers) = channel();
        self.waiting.lock().expect("lock").insert(id, wake.clone());
        let mut remote = Remote {
            id,
            to: Arc::clone(&self.to),
            waiting: Arc::clone(&self.waiting),
            wake,
            answers,
            report: Report::default(),
            over: None,
        };
        let limit = choice.per_host.map_or(0, |limit| limit.get() as u32);
        let host = address.host().expect("served");
        let key = choice.identity.as_deref().and_then(Path::to_str);
        let key = key.unwrap_or_default();
        let text = format!("{key}\nssh://{host}{}", address.written_path());
        let mut body = vec![index(&SERVICES, &service)];
        body.extend(limit.to_le_bytes());
        body.extend(text.as_bytes());
        match remote.call(context, OPEN, &body) {
            Ok(_) => Ok(Box::new(remote)),
            Err(failure) => Err(failure.with_report(remote.report.clone())),
        }
    }
}

struct Remote {
    id: u32,
    to: Arc<Mutex<ChildStdin>>,
    waiting: Waiting,
    /// Sends `None` to the call that waits, when there will be no answer.
    wake: Sender<Option<Vec<u8>>>,
    answers: Receiver<Option<Vec<u8>>>,
    report: Report,
    over: Option<FailureKind>,
}

impl Remote {
    fn call(&mut self, context: &CallContext, order: u8, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let failed = |kind| Failure::new(kind, "the exchange failed");
        if let Some(kind) = self.over {
            return Err(failed(kind));
        }
        let result = self.ask(context, order, body);
        let result = result.and_then(|answer| {
            let answer =
                answer.ok_or_else(|| Failure::new(FailureKind::ConnectionLost, "no child"))?;
            self.report = unpack(&answer[1..]);
            match answer[0] {
                0 => Ok(answer[1 + REPORT..].to_vec()),
                kind => Err(failed(KINDS[usize::from(kind) - 1])),
            }
        });
        self.over = result.as_ref().err().map(Failure::kind);
        result
    }

    fn ask(
        &self,
        context: &CallContext,
        order: u8,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, Failure> {
        context.check()?;
        let wake = self.wake.clone();
        let _guard = context.cancel().on_cancel(move || drop(wake.send(None)));
        if send(&self.to, self.id, &[&[order], body].concat()).is_err() {
            return Ok(None);
        }
        let answer = match context.remaining() {
            Some(left) => self.answers.recv_timeout(left).ok().flatten(),
            None => self.answers.recv().ok().flatten(),
        };
        if answer.is_none() {
            context.check()?;
        }
        Ok(answer)
    }
}

impl Exchange for Remote {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        let room = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let bytes = self.call(context, READ, &room.to_le_bytes())?;
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.call(context, WRITE, data).map(drop)
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        self.call(context, FINISH, &[]).map(drop)
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.waiting.lock().expect("lock").remove(&self.id);
        let _ = send(&self.to, self.id, &[STOP]);
    }
}
