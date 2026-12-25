use std::io::{Cursor, Read};
use std::time::Duration;

use gwz_connect::{CallContext, Exchange, Failure, FailureKind, Report, Service};
use gwz_pool::Lease;
use russh::client::Msg;
use russh::{Channel, ChannelMsg};

use crate::dial::Dial;
use crate::engine::within;

/// How long the server has to close a service whose exchange is finished. The pool does
/// not let anybody wait for the connection longer than this either.
const TO_CLOSE: Duration = Duration::from_secs(2);
/// The most to keep of what the server says beside its answer.
const WORDS: usize = 4096;

/// One service of Git, on a connection that serves nothing else meanwhile.
pub(crate) struct Conversation {
    /// Gone once the exchange is over, and the connection with it.
    line: Option<Line>,
    pushes: bool,
    report: Report,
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
        let line = Line {
            session,
            channel,
            rest: Box::new(std::io::empty()),
            end: End::default(),
        };
        Self {
            line: Some(line),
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
        let mut line = self.line.take().ok_or_else(|| {
            let text = "the exchange with the server is over";
            Failure::new(FailureKind::Protocol, text)
        })?;
        crate::timed(&mut self.report.transferring, || {
            context.check()?;
            let result = act(&mut line)?;
            self.line = Some(line);
            Ok(result)
        })
    }
}

impl Line {
    /// Waits for more output. `false` means that the service ended well.
    async fn more(&mut self) -> Result<bool, Failure> {
        let end = &mut self.end;
        while !(end.closed || end.output && end.status.is_some()) {
            match self.channel.wait().await {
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
        let (kind, text) = match end.status {
            Some(0) if fine => return Ok(false),
            // Some servers give no status.
            None if fine && end.output => return Ok(false),
            None if fine => (
                FailureKind::ConnectionLost,
                "the server closed the service before its end",
            ),
            _ => (
                FailureKind::ServerRefused,
                "Git on the server refused the request: the repository may not exist, or not be \
                 open to this user",
            ),
        };
        Err(Failure::new(kind, text).with_server_words(&end.words))
    }

    /// Sends all of `data` as fast as the server takes it. The library does not
    /// notice on its own that nobody will take any more.
    async fn send(&mut self, data: &[u8]) -> Result<(), Failure> {
        let mut closed = self.session.closed();
        let id = self.channel.id();
        let gone = tokio::select! {
            biased;
            sent = self.channel.data_bytes(data.to_vec()) => match sent {
                Ok(()) => return Ok(()),
                Err(_) => true,
            },
            _ = closed.wait_for(|closed| *closed == Some(id)) => false,
            failure = self.session.ended() => return Err(failure),
        };
        if gone {
            return Err(self.session.ended().await);
        }
        self.wait_for_end().await?;
        let text = "the server closed the service before it had the whole request";
        Err(Failure::new(FailureKind::ConnectionLost, text))
    }

    /// Says that no request follows, and reads what is left.
    async fn wait_for_end(&mut self) -> Result<(), Failure> {
        self.say_end().await;
        while self.more().await? {}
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
            let closed = tokio::time::timeout(TO_CLOSE, self.close()).await;
            if closed.is_ok_and(|closed| closed) {
                self.session.clean();
            }
        });
    }
}

impl Exchange for Conversation {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.on_line(context, |line| {
            loop {
                // From memory, which does not fail.
                let read = line.rest.read(buffer).unwrap_or_default();
                if read > 0 || buffer.is_empty() || !within(context, line.more())?? {
                    return Ok(read);
                }
            }
        })
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.on_line(context, |line| within(context, line.send(data))?)
    }

    /// For a push it waits for the end of the service, whose hooks may still run.
    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        let pushes = self.pushes;
        self.on_line(context, |line| match pushes {
            true => within(context, line.wait_for_end())?,
            false => Ok(()),
        })?;
        if let Some(line) = self.line.take() {
            line.give_back();
        }
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}
