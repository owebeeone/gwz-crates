//! The core's side.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Instant;

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Report, Service, Shape,
};
use gwz_git_url::{Address, Kind};

use crate::PIECE;
use crate::frame::{Ask, Done, Message, Shapes, WIRE};
use crate::outbox::Outbox;

/// The call that the client wants made.
pub struct Call {
    /// The name of the method.
    pub method: String,
    /// Its request.
    pub request: Vec<u8>,
}

/// The core's end of the wire, for one call.
pub struct Core {
    link: Arc<Link>,
    shapes: Shapes,
    cancel: Cancel,
}

type Reply = Result<Done, Failure>;

/// What a call about an exchange waits for.
enum Word {
    Reply(Reply),
    /// The call's context has ended.
    Woken,
    Gone,
}

#[derive(Default)]
struct Exchanges {
    next: u32,
    open: HashMap<u32, Sender<Word>>,
    gone: bool,
}

#[derive(Default)]
struct Link {
    outbox: Outbox,
    exchanges: Mutex<Exchanges>,
}

fn lost() -> Failure {
    let text = "the process of gwz that reaches remotes has ended";
    Failure::new(FailureKind::ConnectionLost, text)
}

fn odd() -> Failure {
    let text = "the process of gwz that reaches remotes gave an answer that makes no sense";
    Failure::new(FailureKind::Protocol, text)
}

/// Tells the client who we are and takes its call. `version` is that of `gwz`, and has to
/// be the client's as well. `input` and `output` are read and written on threads of their
/// own from here on; a read that never returns keeps its thread until the process ends.
///
/// `gone` is called once the client has ended its side, which it also does after the
/// answer. The call is then cancelled, but may be at work where nothing looks at that.
pub fn accept(
    mut input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    version: &str,
    gone: impl FnOnce() + Send + 'static,
) -> Result<(Core, Call), Failure> {
    let link = Arc::new(Link::default());
    let writing = Arc::clone(&link);
    thread::spawn(move || writing.outbox.write_to(output));
    link.outbox.send(&Message::Hello {
        wire: WIRE,
        version: version.to_owned(),
    });
    let ready = greet(&mut input, version).and_then(|()| match Message::read(&mut input) {
        Ok(Some(Message::Call {
            shapes,
            method,
            request,
        })) => Ok((shapes, method, request)),
        _ => Err(lost()),
    });
    let (shapes, method, request) = match ready {
        Ok(ready) => ready,
        Err(failure) => {
            // The client shall learn who we are, and say so itself.
            link.outbox.flush();
            link.outbox.close();
            return Err(failure);
        }
    };
    let cancel = Cancel::new();
    let (reading, ended) = (Arc::clone(&link), cancel.clone());
    // Its callbacks may take a while, and replies are still to be read.
    let end = move || {
        let ended = ended.clone();
        thread::spawn(move || ended.cancel());
    };
    thread::spawn(move || {
        while let Ok(Some(message)) = Message::read(&mut input) {
            match message {
                Message::Cancel => end(),
                Message::Reply(id, reply) => reading.give(id, reply),
                _ => break,
            }
        }
        reading.lose();
        end();
        gone();
    });
    let core = Core {
        link,
        shapes,
        cancel,
    };
    Ok((core, Call { method, request }))
}

/// Reads the other side's first message, and compares.
pub(crate) fn greet(input: &mut impl Read, version: &str) -> Result<(), Failure> {
    let odd = "the other process does not speak as gwz does";
    match Message::read(input) {
        Ok(Some(Message::Hello {
            wire,
            version: theirs,
        })) => {
            if wire == WIRE && theirs == version {
                return Ok(());
            }
            let text = format!(
                "the two processes of gwz are of different versions: this one is {version} \
                 (wire {WIRE}), the other one {} (wire {wire})",
                theirs.escape_default()
            );
            Err(Failure::new(FailureKind::Protocol, text))
        }
        Ok(None) => Err(Failure::new(
            FailureKind::ConnectionLost,
            "the other process of gwz ended before it said anything",
        )),
        _ => Err(Failure::new(FailureKind::Protocol, odd)),
    }
}

impl Core {
    /// Reaches remotes through the client.
    pub fn connector(&self) -> Arc<dyn Connector> {
        Arc::new(Remote {
            link: Arc::clone(&self.link),
            shapes: self.shapes,
        })
    }

    /// Is cancelled when the client says so, or is gone.
    pub fn cancel(&self) -> &Cancel {
        &self.cancel
    }

    /// Sends an event. It waits if many others are still to be sent.
    pub fn event(&self, event: &[u8]) {
        self.link.outbox.wait_for_room();
        self.link.outbox.send(&Message::Event(event.to_vec()));
    }

    /// Ends the call with its answer, and returns once that is sent, or nobody reads it.
    pub fn answer(self, answer: &[u8]) {
        self.link.outbox.send(&Message::Answer(answer.to_vec()));
        self.link.outbox.flush();
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.link.outbox.close();
    }
}

impl Link {
    fn lock(&self) -> MutexGuard<'_, Exchanges> {
        let exchanges = self.exchanges.lock();
        exchanges.unwrap_or_else(PoisonError::into_inner)
    }

    fn give(&self, id: u32, reply: Reply) {
        // It may have been given up in the meantime.
        if let Some(waiting) = self.lock().open.get(&id) {
            let _ = waiting.send(Word::Reply(reply));
        }
    }

    fn lose(&self) {
        let mut exchanges = self.lock();
        exchanges.gone = true;
        for waiting in exchanges.open.values() {
            let _ = waiting.send(Word::Gone);
        }
        self.outbox.close();
    }

    /// The number of a new exchange, and where its replies arrive.
    fn begin(&self) -> Result<(u32, Sender<Word>, Receiver<Word>), Failure> {
        let (sender, receiver) = channel();
        let mut exchanges = self.lock();
        if exchanges.gone {
            return Err(lost());
        }
        let id = exchanges.next;
        // Four thousand million exchanges are not reached in one call.
        exchanges.next = id.wrapping_add(1);
        exchanges.open.insert(id, sender.clone());
        Ok((id, sender, receiver))
    }
}

struct Remote {
    link: Arc<Link>,
    shapes: Shapes,
}

impl Connector for Remote {
    fn shape(&self, address: &Address) -> Option<Shape> {
        address.host()?;
        match address.kind() {
            Kind::Ssh | Kind::Scp => self.shapes[0],
            Kind::Https => self.shapes[1],
            Kind::Http => self.shapes[2],
            _ => None,
        }
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let started = Instant::now();
        let untold = || Report {
            waiting: started.elapsed(),
            ..Report::default()
        };
        let open = || {
            context.check()?;
            if choice
                .identity
                .as_ref()
                .is_some_and(|path| path.to_str().is_none())
            {
                let text = "the name of the key file is not Unicode, which a core in a process of \
                            its own cannot use";
                return Err(Failure::new(FailureKind::BadSetting, text));
            }
            let (id, sender, words) = self.link.begin()?;
            let mut exchange = Ours {
                link: Arc::clone(&self.link),
                id,
                sender,
                words,
                unread: Vec::new(),
                taken: 0,
                known: false,
                report: Report::default(),
                over: None,
            };
            let ask = Ask::Open {
                address: address.text().to_owned(),
                service,
                choice: choice.clone(),
            };
            match exchange.ask(context, ask)? {
                Done::Opened(report) => exchange.report = report,
                _ => return Err(odd()),
            }
            Ok(exchange)
        };
        match open() {
            Ok(exchange) => Ok(Box::new(exchange)),
            Err(failure) if failure.report().is_some() => Err(failure),
            Err(failure) => Err(failure.with_report(untold())),
        }
    }
}

/// An exchange that the client has.
struct Ours {
    link: Arc<Link>,
    id: u32,
    sender: Sender<Word>,
    words: Receiver<Word>,
    /// What the client read beyond what was asked for here, from `taken` on.
    unread: Vec<u8>,
    taken: usize,
    /// Whether the client was asked for it.
    known: bool,
    report: Report,
    over: Option<FailureKind>,
}

impl Ours {
    /// Asks the client and waits for its reply, for as long as `context` allows.
    fn ask(&mut self, context: &CallContext, ask: Ask) -> Result<Done, Failure> {
        context.check()?;
        let woken = self.sender.clone();
        let _guard = context.cancel().on_cancel(move || {
            let _ = woken.send(Word::Woken);
        });
        self.known = true;
        self.link.outbox.send(&Message::Ask(self.id, ask));
        let word = match context.remaining() {
            Some(left) => self.words.recv_timeout(left),
            None => self
                .words
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
        };
        match word {
            Ok(Word::Reply(reply)) => reply,
            Ok(Word::Gone) => Err(lost()),
            _ => Err(context.check().err().unwrap_or_else(odd)),
        }
    }

    /// Makes one call, unless the exchange is over, and ends it if that fails.
    fn step<T>(&mut self, act: impl FnOnce(&mut Self) -> Result<T, Failure>) -> Result<T, Failure> {
        if let Some(kind) = self.over {
            return Err(Failure::new(kind, "the exchange is over"));
        }
        let started = Instant::now();
        let result = act(self);
        self.report.transferring += started.elapsed();
        if let Err(failure) = &result {
            self.end(failure.kind());
        }
        result
    }

    fn end(&mut self, kind: FailureKind) {
        if self.over.replace(kind).is_none() {
            self.link.lock().open.remove(&self.id);
            if self.known {
                self.link.outbox.take_back(self.id);
                self.link.outbox.send(&Message::Ask(self.id, Ask::Drop));
            }
        }
    }
}

impl Exchange for Ours {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.step(|this| {
            context.check()?;
            if buffer.is_empty() {
                return Ok(0);
            }
            if this.taken == this.unread.len() {
                let Done::Data(data) = this.ask(context, Ask::Read)? else {
                    return Err(odd());
                };
                (this.unread, this.taken) = (data, 0);
            }
            let left = &this.unread[this.taken..];
            let count = left.len().min(buffer.len());
            buffer[..count].copy_from_slice(&left[..count]);
            this.taken += count;
            Ok(count)
        })
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.step(|this| {
            context.check()?;
            for piece in data.chunks(PIECE) {
                match this.ask(context, Ask::Write(piece.to_vec()))? {
                    Done::Ready => {}
                    _ => return Err(odd()),
                }
            }
            Ok(())
        })
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        self.step(|this| match this.ask(context, Ask::Finish)? {
            Done::Ready => Ok(()),
            _ => Err(odd()),
        })?;
        self.end(FailureKind::Protocol);
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}

impl Drop for Ours {
    fn drop(&mut self) {
        self.end(FailureKind::Cancelled);
    }
}
