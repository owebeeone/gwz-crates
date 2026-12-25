use std::io::{Cursor, Read};

use gwz_connect::{CallContext, Exchange, Failure, FailureKind, Report, Service};
use russh::client::Msg;
use russh::{Channel, ChannelMsg};

use crate::engine::within;
use crate::session::Session;

/// One service of Git on a connection of its own.
pub(crate) struct Conversation {
    /// Gone once the exchange is over, and the connection with it.
    line: Option<Line>,
    pushes: bool,
    report: Report,
}

struct Line {
    session: Session,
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
}

impl Conversation {
    pub(crate) fn new(
        session: Session,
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
                    self.rest = Box::new(Cursor::new(data));
                    return Ok(true);
                }
                Some(ChannelMsg::Eof) => end.output = true,
                Some(ChannelMsg::Close) => end.closed = true,
                Some(ChannelMsg::ExitStatus { exit_status }) => end.status = Some(exit_status),
                Some(ChannelMsg::ExitSignal { .. }) => end.status = Some(u32::MAX),
                Some(_) => {}
                None => return Err(self.session.ended().await),
            }
        }
        let (kind, text) = match end.status {
            Some(0) => return Ok(false),
            // Some servers give no status.
            None if end.output => return Ok(false),
            None => (
                FailureKind::ConnectionLost,
                "the server closed the service before its end",
            ),
            Some(_) => (
                FailureKind::ServerRefused,
                "Git on the server refused the request: the repository may not exist, or not be \
                 open to this user",
            ),
        };
        Err(Failure::new(kind, text))
    }

    /// Sends all of `data` as fast as the server takes it. The library does not
    /// notice on its own that nobody will take any more.
    async fn send(&mut self, data: &[u8]) -> Result<(), Failure> {
        let closed = self.session.closed();
        let gone = tokio::select! {
            biased;
            sent = self.channel.data_bytes(data.to_vec()) => match sent {
                Ok(()) => return Ok(()),
                Err(_) => true,
            },
            () = closed.notified() => false,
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
        // Without a connection `more` tells why.
        let _ = self.channel.eof().await;
        while self.more().await? {}
        Ok(())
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
        self.line = None;
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}
