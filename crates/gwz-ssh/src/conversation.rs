use std::io::{Cursor, Read};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Exchange, Failure, FailureKind, Report, Service};
use gwz_pool::Lease;
use russh::client::Msg;
use russh::{Channel, ChannelMsg, Error};
use tokio::time::{sleep, timeout};

use crate::dial::Dial;
use crate::engine::{Stall, within};

/// How long the server has to close a service whose exchange is finished. The pool does
/// not let anybody wait for the connection longer than this either.
const TO_CLOSE: Duration = Duration::from_secs(2);
/// The most to keep of what the server says beside its answer.
const WORDS: usize = 4096;
/// How much of a request to send at a time. Each part that goes shows that the server
/// takes it, however long all of it needs.
const PART: usize = 32 * 1024;

/// One service of Git, on a connection that serves nothing else meanwhile.
pub(crate) struct Conversation {
    kept: Arc<Mutex<Kept>>,
    pushes: bool,
    report: Report,
}

/// What is between two calls. A call holds the lock.
struct Kept {
    /// Gone once the exchange is over, and the connection with it.
    line: Option<Line>,
    /// When the last call ended.
    since: Instant,
    /// The next call took too long to come.
    late: bool,
}

struct Line {
    session: Lease<Dial>,
    channel: Channel<Msg>,
    /// Output that has arrived and was not read.
    rest: Box<dyn Read + Send>,
    end: End,
}

/// What the server has said about the end of the service.
#[derive(Default)]
struct End {
    output: bool,
    closed: bool,
    status: Option<u32>,
    /// There was some output.
    answered: bool,
    /// The server was told that no request follows.
    told: bool,
    /// What it said to people.
    words: Vec<u8>,
}

impl Conversation {
    pub(crate) fn new(
        session: Lease<Dial>,
        channel: Channel<Msg>,
        service: Service,
        report: Report,
    ) -> Self {
        let (runtime, limit) = (session.runtime(), session.limits.work);
        let line = Line {
            session,
            channel,
            rest: Box::new(std::io::empty()),
            end: End::default(),
        };
        let kept = Arc::new(Mutex::new(Kept {
            line: Some(line),
            since: Instant::now(),
            late: false,
        }));
        runtime.spawn(watch(Arc::downgrade(&kept), limit));
        Self {
            kept,
            pushes: matches!(service, Service::ReceivePackList | Service::ReceivePack),
            report,
        }
    }

    /// Lets go of the connection if `act` fails.
    fn on_line<T>(
        &mut self,
        context: &CallContext,
        act: impl FnOnce(&mut Line) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let mut line = kept.line.take().ok_or_else(|| match kept.late {
            true => {
                let text = "the connection was closed, since GWZ had nothing for the server for \
                            too long";
                Failure::new(FailureKind::TimedOut, text)
            }
            false => {
                let text = "the exchange with the server is over";
                Failure::new(FailureKind::Protocol, text)
            }
        })?;
        crate::timed(&mut self.report.transferring, || {
            context.check()?;
            let result = act(&mut line)?;
            (kept.line, kept.since) = (Some(line), Instant::now());
            Ok(result)
        })
    }
}

/// Lets go of the connection when no call has come for as long as `limit`, for then
/// something is wrong with whoever makes the request.
async fn watch(kept: Weak<Mutex<Kept>>, limit: Duration) {
    let mut left = limit;
    while !left.is_zero() {
        sleep(left).await;
        let Some(kept) = kept.upgrade() else {
            return;
        };
        left = limit;
        // Else a call is at work.
        if let Ok(mut kept) = kept.try_lock() {
            left = limit.saturating_sub(kept.since.elapsed());
            if left.is_zero() {
                kept.late = kept.line.take().is_some();
            }
        }
    }
}

impl Line {
    /// Waits for more output. `false` means that the service ended well.
    async fn more(&mut self, stall: &Stall) -> Result<bool, Failure> {
        let end = &mut self.end;
        while !(end.closed || end.output && end.status.is_some()) {
            let news = self.channel.wait().await;
            // Also that it has room for more of the request.
            stall.moved();
            match news {
                Some(ChannelMsg::Data { data }) => {
                    end.answered = true;
                    self.rest = Box::new(Cursor::new(data));
                    return Ok(true);
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    let room = WORDS - end.words.len();
                    end.words.extend(&data[..room.min(data.len())]);
                }
                Some(ChannelMsg::Eof) => end.output = true,
                Some(ChannelMsg::Close) => end.closed = true,
                Some(ChannelMsg::ExitStatus { exit_status }) => end.status = Some(exit_status),
                Some(ChannelMsg::ExitSignal { .. }) => end.status = Some(u32::MAX),
                Some(_) => {}
                None => return Err(self.session.ended().await),
            }
        }
        // Words and no answer are a refusal, as for 1.0.22, whatever the status.
        let fine = end.answered || end.words.is_empty();
        let failure = match end.status {
            Some(0) if fine => return Ok(false),
            // Some servers give no status.
            None if fine && end.output => return Ok(false),
            None if fine => {
                let text = "the server closed the service before its end";
                Failure::new(FailureKind::ConnectionLost, text)
            }
            _ => {
                // Often it is open to another key, which came later in the agent.
                let who = match &self.session.key {
                    Some(key) => format!("the key {key}"),
                    None => "this user".to_owned(),
                };
                let text = format!(
                    "Git on the server refused the request: the repository may not exist, or not \
                     be open to {who}"
                );
                Failure::new(FailureKind::ServerRefused, text)
            }
        };
        Err(failure.with_server_words(&end.words))
    }

    /// Sends all of `data` as fast as the server takes it. The library does not
    /// notice on its own that nobody will take any more.
    async fn send(&mut self, stall: &Stall, data: &[u8]) -> Result<(), Failure> {
        let mut closed = self.session.closed();
        let id = self.channel.id();
        let sent = async {
            for part in data.chunks(PART) {
                stall.moved();
                self.channel.data_bytes(part.to_vec()).await?;
            }
            Ok::<_, Error>(())
        };
        let gone = tokio::select! {
            biased;
            sent = sent => match sent {
                Ok(()) => return Ok(()),
                Err(_) => true,
            },
            _ = closed.wait_for(|closed| *closed == Some(id)) => false,
            failure = self.session.ended() => return Err(failure),
        };
        if gone {
            return Err(self.session.ended().await);
        }
        self.wait_for_end(stall).await?;
        let text = "the server closed the service before it had the whole request";
        Err(Failure::new(FailureKind::ConnectionLost, text))
    }

    /// Says that no request follows, and reads what is left.
    async fn wait_for_end(&mut self, stall: &Stall) -> Result<(), Failure> {
        self.say_end().await;
        while self.more(stall).await? {}
        Ok(())
    }

    async fn say_end(&mut self) {
        if !std::mem::replace(&mut self.end.told, true) {
            // Without a connection the next read tells why.
            let _ = self.channel.eof().await;
        }
    }

    /// Waits until the server has closed the service, and says whether it did. What it
    /// still sends is thrown away.
    async fn close(&mut self) -> bool {
        self.say_end().await;
        while !self.end.closed {
            match self.channel.wait().await {
                Some(ChannelMsg::Close) => self.end.closed = true,
                Some(_) => {}
                None => return false,
            }
        }
        true
    }

    /// Gives the connection back, once the service is closed. Nobody but the next to use
    /// it waits for that. One whose service does not end is closed.
    ///
    /// The `sshd` of Windows gives a forced command (`ForceCommand`, or `command=` for a
    /// key) the request of the service before instead of its own. That may name another
    /// repository, and nothing tells. So a server on Windows gets a connection for each.
    fn give_back(mut self) {
        if self.session.on_windows() {
            return;
        }
        if self.end.closed {
            return self.session.clean();
        }
        self.session.finishing();
        let runtime = self.session.runtime();
        runtime.spawn(async move {
            let closed = timeout(TO_CLOSE, self.close()).await;
            if closed.is_ok_and(|closed| closed) {
                self.session.clean();
            }
        });
    }
}

impl Exchange for Conversation {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.on_line(context, |line| {
            let stall = line.session.silence();
            loop {
                // From memory, which does not fail.
                let read = line.rest.read(buffer).unwrap_or_default();
                if read > 0 || buffer.is_empty() || !within(context, &stall, line.more(&stall))?? {
                    return Ok(read);
                }
            }
        })
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.on_line(context, |line| {
            let stall = line.session.silence();
            within(context, &stall, line.send(&stall, data))?
        })
    }

    /// For a push it waits for the end of the service, whose hooks may still run. They
    /// owe no word.
    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        let pushes = self.pushes;
        self.on_line(context, |line| match pushes {
            true => {
                let late = "the server did not end the service in time after the push";
                let stall = Stall::new(Some(line.session.limits.work), late);
                within(context, &stall, line.wait_for_end(&stall))?
            }
            false => Ok(()),
        })?;
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(line) = kept.line.take() {
            line.give_back();
        }
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}
