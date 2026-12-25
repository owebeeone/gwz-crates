use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, IdentityKind, Report, Service,
    Shape,
};
use gwz_git_url::Address;

/// Makes an answer from a request.
pub type Reply = Box<dyn FnOnce(&[u8]) -> Vec<u8> + Send>;

/// One thing the far end does. A script is a list of them, in order.
pub enum Step {
    /// Do nothing for a while.
    Pause(Duration),
    /// Do nothing any more.
    Hang,
    /// Fail with this kind. Before [`Step::Open`] the open fails, and a
    /// connection lost there is replaced once, with a new script.
    Fail(FailureKind),
    /// Let the open succeed.
    Open,
    /// Take a request: all that is written until the first read.
    Take,
    /// Answer with these bytes.
    Answer(Vec<u8>),
    /// Answer with what this makes of the request taken last.
    Reply(Reply),
}

type Script = dyn Fn(&Address, Service) -> Vec<Step> + Send + Sync;

/// The connections to one host.
#[derive(Default)]
struct Host {
    busy: usize,
    idle: usize,
}

type Hosts = Arc<Mutex<HashMap<String, Host>>>;

/// A connector without a network. It keeps the contract of [`Connector`]
/// whatever the script does, counts connections per host, and reports a key
/// file as its identity when the choice names one.
///
/// A script ends the answer where it ends, so that a read then gives 0.
pub struct Fake {
    shape: Shape,
    script: Box<Script>,
    hosts: Hosts,
}

impl Fake {
    /// Serves every address that names a host, with exchanges of `shape`.
    /// `script` is asked once for each connection tried.
    pub fn new(
        shape: Shape,
        script: impl Fn(&Address, Service) -> Vec<Step> + Send + Sync + 'static,
    ) -> Self {
        Self {
            shape,
            script: Box::new(script),
            hosts: Hosts::default(),
        }
    }

    fn start(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
        report: &mut Report,
    ) -> Result<FakeExchange, Failure> {
        let host = address.host().unwrap_or_default().to_owned();
        let asked = Instant::now();
        let place = Place::wait(context, &self.hosts, host, choice);
        report.waiting = asked.elapsed();
        let (place, reused) = place?;
        let mut exchange = FakeExchange {
            place: Some(place),
            steps: VecDeque::new(),
            request: Vec::new(),
            taken: Vec::new(),
            report: Report::default(),
            over: None,
        };
        loop {
            report.attempts += 1;
            report.reused = reused && report.attempts == 1;
            exchange.steps = (self.script)(address, service).into();
            let started = Instant::now();
            let ready = exchange.advance(context);
            report.connecting += started.elapsed();
            match ready {
                Err(lost) if lost.kind() == FailureKind::ConnectionLost && report.attempts == 1 => {
                }
                Err(failure) => return Err(failure),
                Ok(()) => break,
            }
        }
        if !matches!(exchange.steps.pop_front(), Some(Step::Open)) {
            return Err(misused("the script has no Open where the open ends"));
        }
        report.identity = choice.identity.as_ref().map(|_| IdentityKind::KeyFile);
        exchange.report = report.clone();
        Ok(exchange)
    }
}

impl Connector for Fake {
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
        let mut report = Report::default();
        match self.start(context, address, service, choice, &mut report) {
            Ok(exchange) => Ok(Box::new(exchange)),
            Err(failure) => Err(failure.with_report(report)),
        }
    }
}

fn misused(text: &str) -> Failure {
    Failure::new(FailureKind::Protocol, text)
}

/// One place under the limit, given back when dropped.
struct Place {
    hosts: Hosts,
    host: String,
    clean: bool,
}

impl Place {
    /// Waits for a place, and says whether an idle connection came with it.
    fn wait(
        context: &CallContext,
        hosts: &Hosts,
        host: String,
        choice: &Choice,
    ) -> Result<(Self, bool), Failure> {
        loop {
            context.check()?;
            let mut all = hosts.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = all.entry(host.clone()).or_default();
            if choice.per_host.is_none_or(|limit| entry.busy < limit.get()) {
                let reused = entry.idle > 0;
                entry.idle -= usize::from(reused);
                entry.busy += 1;
                let (hosts, clean) = (Arc::clone(hosts), false);
                return Ok((Self { hosts, host, clean }, reused));
            }
            drop(all);
            context.wait_until(Instant::now() + Duration::from_millis(1))?;
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut all = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = all.entry(std::mem::take(&mut self.host)).or_default();
        entry.busy -= 1;
        entry.idle += usize::from(self.clean);
    }
}

struct FakeExchange {
    place: Option<Place>,
    steps: VecDeque<Step>,
    request: Vec<u8>,
    taken: Vec<u8>,
    report: Report,
    over: Option<FailureKind>,
}

impl FakeExchange {
    /// Goes through pauses and faults, up to the next step of another kind.
    fn advance(&mut self, context: &CallContext) -> Result<(), Failure> {
        loop {
            context.check()?;
            match self.steps.front() {
                Some(Step::Pause(time)) => context.wait_until(Instant::now() + *time)?,
                Some(Step::Hang) => {
                    context.wait_until(Instant::now() + Duration::from_secs(60))?;
                    continue;
                }
                Some(Step::Fail(kind)) => return Err(Failure::new(*kind, "the script fails here")),
                _ => return Ok(()),
            }
            self.steps.pop_front();
        }
    }

    /// Makes one call, unless the exchange is over, and ends it if that fails.
    fn call<T>(&mut self, act: impl FnOnce(&mut Self) -> Result<T, Failure>) -> Result<T, Failure> {
        if let Some(kind) = self.over {
            return Err(Failure::new(kind, "the exchange is over"));
        }
        let started = Instant::now();
        let result = act(self);
        self.report.transferring += started.elapsed();
        self.over = result.as_ref().err().map(Failure::kind);
        result
    }
}

impl Exchange for FakeExchange {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.call(|this| {
            loop {
                this.advance(context)?;
                if buffer.is_empty() {
                    return Ok(0);
                }
                match this.steps.pop_front() {
                    Some(Step::Take) if this.request.is_empty() => {
                        return Err(misused("a read where a request is due"));
                    }
                    Some(Step::Take) => this.taken = std::mem::take(&mut this.request),
                    Some(Step::Reply(reply)) => {
                        let answer = Step::Answer(reply(&this.taken));
                        this.steps.push_front(answer);
                    }
                    Some(Step::Answer(mut bytes)) => {
                        let count = bytes.len().min(buffer.len());
                        buffer[..count].copy_from_slice(&bytes[..count]);
                        if count < bytes.len() {
                            this.steps.push_front(Step::Answer(bytes.split_off(count)));
                        }
                        if count > 0 {
                            return Ok(count);
                        }
                    }
                    _ => return Ok(0),
                }
            }
        })
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.call(|this| {
            this.advance(context)?;
            if this.steps.is_empty() {
                let text = "a write after the far end closed";
                return Err(Failure::new(FailureKind::ConnectionLost, text));
            }
            this.request.extend_from_slice(data);
            Ok(())
        })
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        self.call(|this| {
            this.advance(context)?;
            while this.steps.pop_front().is_some() {
                this.advance(context)?;
            }
            Ok(())
        })?;
        if let Some(mut place) = self.place.take() {
            place.clean = true;
        }
        self.over = Some(FailureKind::Protocol);
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}
