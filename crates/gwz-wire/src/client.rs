//! The client's side.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;

use gwz_connect::{CallContext, Cancel, Connector, Exchange, Failure, FailureKind, Shape};
use gwz_git_url::{Platform, parse};

use crate::core::{Call, greet};
use crate::frame::{Ask, Done, Message, Shapes, WIRE};
use crate::outbox::Outbox;
use crate::{MOST_EXCHANGES, PIECE};

/// Has a core make one call, and gives its answer.
///
/// `input` and `output` are the core's standard output and input; `version` is that of
/// `gwz`, and has to be the core's as well. Events go to `event` as they come. What the
/// core wants from a remote is done through `connector`, which so decides what the core
/// may have: it is told what the core asks for and nothing else.
///
/// If `context` is cancelled, the core is told, and its answer is still waited for. A core that
/// does not give one has to be ended by whoever started it; then this returns too.
pub fn serve(
    context: &CallContext,
    mut input: impl Read,
    output: impl Write + Send + 'static,
    version: &str,
    connector: &Arc<dyn Connector>,
    call: Call,
    event: &mut dyn FnMut(&[u8]),
) -> Result<Vec<u8>, Failure> {
    let outbox = Arc::new(Outbox::default());
    let writing = Arc::clone(&outbox);
    thread::spawn(move || writing.write_to(output));
    let _closing = Closing(Arc::clone(&outbox));
    outbox.send(&Message::Hello {
        wire: WIRE,
        version: version.to_owned(),
    });
    // Also a core that is refused shall learn who we are, and say so itself.
    greet(&mut input, version).inspect_err(|_| outbox.flush())?;
    outbox.send(&Message::Call {
        shapes: shapes(&**connector),
        method: call.method,
        request: call.request,
    });
    let telling = Arc::clone(&outbox);
    let _guard = context
        .cancel()
        .on_cancel(move || telling.send(&Message::Cancel));
    let mut exchanges = Exchanges::default();
    loop {
        match Message::read(&mut input) {
            Ok(Some(Message::Event(bytes))) => event(&bytes),
            Ok(Some(Message::Answer(answer))) => return Ok(answer),
            Ok(Some(Message::Ask(id, ask))) => {
                let held = exchanges.take(id, ask, connector, &outbox);
                held.ok_or_else(misbehaves)?;
            }
            Ok(None) => return Err(ended()),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                return Err(misbehaves());
            }
            Err(error) => return Err(ended().with_source(error)),
            Ok(Some(_)) => return Err(misbehaves()),
        }
    }
}

fn ended() -> Failure {
    let text = "the core of gwz ended before it gave an answer";
    Failure::new(FailureKind::ConnectionLost, text)
}

fn misbehaves() -> Failure {
    let text = "the core of gwz does not keep to the rules between it and its client";
    Failure::new(FailureKind::Protocol, text)
}

/// No message is sent after this is dropped.
struct Closing(Arc<Outbox>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn shapes(connector: &dyn Connector) -> Shapes {
    ["ssh", "https", "http"].map(|scheme| -> Option<Shape> {
        let address = parse(&format!("{scheme}://host/path"), Platform::native());
        connector.shape(&address)
    })
}

#[derive(Default)]
struct Exchanges {
    held: HashMap<u32, Held>,
    /// Each thread of an exchange has one, also when the core has dropped the exchange.
    threads: Arc<()>,
}

/// An exchange, or one that is being opened, on a thread of its own. Dropping this ends it.
struct Held {
    cancel: Cancel,
    asks: SyncSender<Ask>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Exchanges {
    /// Passes on what the core asks, or gives `None` if it may not ask that.
    fn take(
        &mut self,
        id: u32,
        ask: Ask,
        connector: &Arc<dyn Connector>,
        outbox: &Arc<Outbox>,
    ) -> Option<()> {
        match ask {
            Ask::Drop => {
                // Cancelled first, so that no reply is added after this.
                drop(self.held.remove(&id)?);
                outbox.take_back(id);
                Some(())
            }
            Ask::Open { .. } => {
                if Arc::strong_count(&self.threads) > MOST_EXCHANGES || self.held.contains_key(&id)
                {
                    return None;
                }
                // One ask may wait while the thread is about to take the next one.
                let (asks, asked) = sync_channel(1);
                let cancel = Cancel::new();
                let exchange = Theirs {
                    id,
                    connector: Arc::clone(connector),
                    context: CallContext::new(cancel.clone(), None),
                    outbox: Arc::clone(outbox),
                    _thread: Arc::clone(&self.threads),
                };
                thread::spawn(move || exchange.run(&asked));
                asks.try_send(ask).ok()?;
                self.held.insert(id, Held { cancel, asks });
                Some(())
            }
            // A core asks again only when it has read the reply, which so waits no more.
            _ if outbox.has(id) => None,
            ask => self.held.get(&id)?.asks.try_send(ask).ok(),
        }
    }
}

/// What the thread of an exchange has.
struct Theirs {
    id: u32,
    connector: Arc<dyn Connector>,
    context: CallContext,
    outbox: Arc<Outbox>,
    _thread: Arc<()>,
}

impl Theirs {
    fn reply(&self, reply: Result<Done, Failure>) {
        let reply = Message::Reply(self.id, reply);
        self.outbox.send_unless(self.context.cancel(), &reply);
    }

    fn run(self, asked: &Receiver<Ask>) {
        let mut exchange: Option<Box<dyn Exchange>> = None;
        // It ends when the core has dropped the exchange.
        while let Ok(ask) = asked.recv() {
            // The core would wait for ever if this thread died without a word.
            let mut unanswered = Unanswered(Some(&self));
            let reply = self.act(&mut exchange, ask);
            unanswered.0 = None;
            self.reply(reply);
        }
    }

    fn act(&self, exchange: &mut Option<Box<dyn Exchange>>, ask: Ask) -> Result<Done, Failure> {
        let context = &self.context;
        match (ask, exchange) {
            (
                Ask::Open {
                    address,
                    service,
                    choice,
                },
                exchange @ None,
            ) => {
                let address = parse(&address, Platform::native());
                let opened = self.connector.open(context, &address, service, &choice)?;
                let report = opened.report();
                *exchange = Some(opened);
                Ok(Done::Opened(report))
            }
            (Ask::Read, Some(exchange)) => {
                let mut buffer = vec![0; PIECE];
                let count = exchange.read(context, &mut buffer)?;
                buffer.truncate(count);
                Ok(Done::Data(buffer))
            }
            (Ask::Write(data), Some(exchange)) => {
                exchange.write(context, &data).map(|()| Done::Ready)
            }
            (Ask::Finish, Some(exchange)) => exchange.finish(context).map(|()| Done::Ready),
            _ => Err(misbehaves()),
        }
    }
}

struct Unanswered<'a>(Option<&'a Theirs>);

impl Drop for Unanswered<'_> {
    fn drop(&mut self) {
        if let Some(theirs) = self.0 {
            let text = "what reaches remotes in gwz has failed";
            theirs.reply(Err(Failure::new(FailureKind::Protocol, text)));
        }
    }
}
