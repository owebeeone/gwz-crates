//! One service of Git: a list, or one round of a transfer, as one request.

use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use gwz_connect::{CallContext, Exchange, Failure, FailureKind, Report, Service, Stall};
use gwz_pool::{Key, Lease, Pool};
use hyper::body::{Body, Incoming};
use hyper::{Method, Request, Response, header};
use socket2::SockRef;

use crate::dial::{Dial, LATE};
use crate::link::{Whole, drive};
use crate::proxy::Hop;
use crate::{Http, Limits};

/// The most of a request that is held.
const HELD: usize = 1 << 20;
/// The most of an unread answer that is read so that its connection can serve again,
/// how long the server may be silent meanwhile, and how long it may take in all.
const REST: usize = 64 * 1024;
const WAIT: Duration = Duration::from_millis(100);
const DRAIN: Duration = Duration::from_millis(300);
/// The longest request after which a connection serves again. A server may answer
/// before it has taken all of a request, and nothing tells how much of one still waits
/// to leave the machine, where the next request would wait behind it.
const SPENT: usize = 64 * 1024;
/// The most of a server's words about a refusal that is read.
const WORDS: usize = 4096;

/// Where the requests of an exchange go.
pub(crate) struct Target {
    pub(crate) key: Key,
    /// The host as a request names it, with a port that is not the usual one.
    pub(crate) authority: String,
    /// The repository's path, without a slash at its end.
    pub(crate) base: String,
    pub(crate) limit: NonZeroUsize,
    /// The proxy on the way, if there is one.
    pub(crate) via: Option<Hop>,
}

/// Where the answer is.
enum Answer {
    /// No request was sent.
    Unasked,
    /// Its head has arrived and was not looked at.
    Unjudged(Response<Incoming>),
    Body(Incoming),
    /// It has been read to its end.
    Done,
}

pub(crate) struct Started {
    pool: Arc<Pool<Dial>>,
    limits: Limits,
    version: String,
    target: Target,
    service: Service,
    /// Gone once the exchange is over, or the answer is.
    lease: Option<Lease<Dial>>,
    request: Vec<u8>,
    answer: Answer,
    /// What has arrived of the answer and was not read.
    rest: Bytes,
    over: bool,
    report: Report,
}

/// Borrows a connection, and for a list sends the request and waits for the head of
/// the answer. What that says is for the first read to tell.
pub(crate) fn open(
    http: &Http,
    context: &CallContext,
    target: Target,
    service: Service,
    report: &mut Report,
) -> Result<Started, Failure> {
    let mut started = Started {
        pool: Arc::clone(&http.pool),
        limits: http.settings.limits,
        version: http.settings.version.clone(),
        target,
        service,
        lease: None,
        request: Vec::new(),
        answer: Answer::Unasked,
        rest: Bytes::new(),
        over: false,
        report: Report::default(),
    };
    let done = started.begin(context);
    *report = started.report.clone();
    done.map(|()| started)
}

/// Why a request got no answer.
struct Lost {
    failure: Failure,
    /// None of it was sent.
    unsent: bool,
    /// Nothing of an answer had arrived.
    unheard: bool,
}

fn lost(error: hyper::Error) -> Failure {
    let (kind, text) = match error.is_parse() {
        true => (
            FailureKind::Protocol,
            "the server's answer is not one of HTTP",
        ),
        false => (
            FailureKind::ConnectionLost,
            "the connection to the server was lost",
        ),
    };
    Failure::new(kind, text).with_source(error)
}

fn over() -> Failure {
    let text = "the exchange with the server is over";
    Failure::new(FailureKind::Protocol, text)
}

impl Started {
    fn lists(&self) -> bool {
        matches!(
            self.service,
            Service::UploadPackList | Service::ReceivePackList
        )
    }

    fn name(&self) -> &'static str {
        match self.service {
            Service::UploadPackList | Service::UploadPack => "git-upload-pack",
            Service::ReceivePackList | Service::ReceivePack => "git-receive-pack",
        }
    }

    /// A list may be asked once more, on another connection, if the first one dies
    /// before a byte of an answer came.
    fn begin(&mut self, context: &CallContext) -> Result<(), Failure> {
        let mut again = self.lists();
        loop {
            let failure = match self.borrow(context) {
                Ok(()) if !self.lists() => return Ok(()),
                Ok(()) => match self.send(context) {
                    Ok(response) => {
                        self.answer = Answer::Unjudged(response);
                        return Ok(());
                    }
                    Err(lost) if !lost.unheard => return Err(lost.failure),
                    Err(lost) => lost.failure,
                },
                Err(failure) => failure,
            };
            if !again || failure.kind() != FailureKind::ConnectionLost {
                return Err(failure);
            }
            context.check()?;
            (again, self.lease) = (false, None);
        }
    }

    /// Borrows a connection that is open. One that the server has closed while it was
    /// idle is closed here too, and another takes its place.
    fn borrow(&mut self, context: &CallContext) -> Result<(), Failure> {
        let (key, limit) = (&self.target.key, self.target.limit);
        loop {
            let borrowed = self.pool.borrow(key, &self.target.via, limit, context);
            let mut lease = borrowed.inspect_err(|failure| {
                if let Some(tried) = failure.report() {
                    self.report.attempts += tried.attempts;
                    self.report.waiting += tried.waiting;
                    self.report.connecting += tried.connecting;
                }
            })?;
            let tried = lease.report();
            self.report.attempts += tried.attempts;
            self.report.waiting += tried.waiting;
            self.report.reused = tried.reused;
            if !tried.reused {
                self.report.connecting += lease.connecting;
                self.lease = Some(lease);
                return Ok(());
            }
            if lease.usable(context)? {
                self.lease = Some(lease);
                return Ok(());
            }
        }
    }

    /// Sends the request on the borrowed connection and waits for the head of the answer.
    fn send(&mut self, context: &CallContext) -> Result<Response<Incoming>, Lost> {
        let request = self.request().map_err(|failure| Lost {
            failure,
            unsent: false,
            unheard: false,
        })?;
        let conn = self.lease.as_deref_mut();
        let conn = conn.expect("borrowed before a request is sent");
        conn.stall.turn(self.limits.silence, LATE);
        let before = conn.heard.load(Ordering::Relaxed);
        let sent = conn.sender.try_send_request(request);
        let failed = match drive(&mut conn.link, context, &conn.stall, sent) {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(mut error)) => {
                let unsent = error.take_message().is_some();
                (lost(error.into_error()), unsent)
            }
            Err(failure) => (failure, false),
        };
        // What has not left the machine of a request that is given up is discarded
        // with the socket, so that no server carries it out after all.
        let _ = SockRef::from(&conn.look).set_linger(Some(Duration::ZERO));
        Err(Lost {
            failure: failed.0,
            unsent: failed.1,
            unheard: conn.heard.load(Ordering::Relaxed) == before,
        })
    }

    /// The request as Git would make it. No user name or password of the address is in
    /// it.
    fn request(&self) -> Result<Request<Whole>, Failure> {
        let (name, base) = (self.name(), &self.target.base);
        // A proxy that is not tunnelled through is told the whole address.
        let via = self.target.via.as_ref();
        let forwarder = via.filter(|_| self.target.key.scheme == "http");
        let start = match forwarder {
            Some(_) => format!("http://{}", self.target.authority),
            None => String::new(),
        };
        let mut builder = Request::builder()
            .header(header::HOST, &self.target.authority)
            .header(
                header::USER_AGENT,
                format!("git/2.0 (gwz {})", self.version),
            );
        if let Some(authorization) = forwarder.and_then(|hop| hop.authorization.clone()) {
            builder = builder.header(header::PROXY_AUTHORIZATION, authorization);
        }
        // Git writes the service behind what the address may have of a query.
        let mark = if base.contains('?') { '&' } else { '?' };
        let builder = match self.lists() {
            true => builder
                .method(Method::GET)
                .uri(format!("{start}{base}/info/refs{mark}service={name}"))
                .header(header::ACCEPT, "*/*"),
            false => builder
                .method(Method::POST)
                .uri(format!("{start}{base}/{name}"))
                .header(
                    header::CONTENT_TYPE,
                    format!("application/x-{name}-request"),
                )
                .header(header::ACCEPT, format!("application/x-{name}-result")),
        };
        let body = Whole(Bytes::copy_from_slice(&self.request));
        builder.body(body).map_err(|_| {
            let text = "the address has a host or a path that cannot be sent to a server";
            Failure::new(FailureKind::Protocol, text)
        })
    }

    /// Sends the request of a transfer. It goes out again, on another connection, only
    /// if none of it left.
    fn post(&mut self, context: &CallContext) -> Result<(), Failure> {
        let mut again = true;
        loop {
            // It may have been idle since the open, and died then.
            let usable = match self.lease.as_deref_mut() {
                Some(conn) => conn.usable(context)?,
                None => false,
            };
            if !usable {
                self.lease = None;
                self.borrow(context)?;
            }
            match self.send(context) {
                Ok(response) => {
                    self.answer = Answer::Unjudged(response);
                    return Ok(());
                }
                Err(lost) if lost.unsent && again => (again, self.lease) = (false, None),
                Err(lost) => return Err(lost.failure),
            }
        }
    }

    /// Looks at the head of the answer, if nobody has.
    fn judge(&mut self, context: &CallContext) -> Result<(), Failure> {
        let response = match std::mem::replace(&mut self.answer, Answer::Done) {
            Answer::Unjudged(response) => response,
            other => {
                self.answer = other;
                return Ok(());
            }
        };
        let status = response.status().as_u16();
        let kind = response.headers().get(header::CONTENT_TYPE);
        let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
        let what = if self.lists() {
            "advertisement"
        } else {
            "result"
        };
        let expected = format!("application/x-{}-{what}", self.name());
        // Without what may follow the type, such as a character set.
        let bare = kind.split(';').next().unwrap_or_default().trim();
        if status == 200 && bare.eq_ignore_ascii_case(&expected) {
            self.answer = Answer::Body(response.into_body());
            return Ok(());
        }
        // What a proxy says about who may use it is not passed on.
        let plain = kind.starts_with("text/plain") && status != 407;
        let failure = refusal(status);
        let words = match plain {
            true => self.collect(context, &mut response.into_body(), WORDS)?,
            false => None,
        };
        Err(match words {
            Some(words) => failure.with_server_words(&words),
            None => failure,
        })
    }

    /// The next part of the answer, or `None` at its end.
    fn part(
        &mut self,
        context: &CallContext,
        body: &mut Incoming,
        stall: Option<&Stall>,
    ) -> Result<Option<Bytes>, Failure> {
        let conn = self.lease.as_deref_mut();
        let conn = conn.ok_or_else(over)?;
        loop {
            let next = std::future::poll_fn(|task| Pin::new(&mut *body).poll_frame(task));
            let stall = stall.unwrap_or(&conn.stall);
            match drive(&mut conn.link, context, stall, next)? {
                None => return Ok(None),
                Some(Err(error)) => return Err(lost(error)),
                // Else they are trailers.
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    /// What is left of the answer, if it is no longer than `most` and comes without a
    /// long wait. Only the end of the context is a failure.
    fn collect(
        &mut self,
        context: &CallContext,
        body: &mut Incoming,
        most: usize,
    ) -> Result<Option<Vec<u8>>, Failure> {
        let stall = Stall::new(Some(WAIT), LATE);
        let limited = context.with_deadline(Instant::now() + DRAIN);
        let mut all = Vec::new();
        while !body.is_end_stream() {
            match self.part(&limited, body, Some(&stall)) {
                Ok(Some(data)) if all.len() + data.len() <= most => all.extend_from_slice(&data),
                Ok(None) => break,
                _ => {
                    context.check()?;
                    return Ok(None);
                }
            }
            stall.moved();
        }
        Ok(Some(all))
    }

    /// Gives the connection back, the answer having been read to its end.
    fn give_back(&mut self) {
        self.answer = Answer::Done;
        if let Some(lease) = self.lease.take()
            && lease.open()
            && self.request.len() <= SPENT
        {
            lease.clean();
        }
    }

    fn take(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        if let Answer::Unasked = self.answer {
            self.post(context)?;
        }
        self.judge(context)?;
        if let Some(conn) = &self.lease {
            conn.stall.turn(self.limits.silence, LATE);
        }
        loop {
            if !self.rest.is_empty() || buffer.is_empty() {
                let count = buffer.len().min(self.rest.len());
                self.rest.copy_to_slice(&mut buffer[..count]);
                return Ok(count);
            }
            let mut body = match std::mem::replace(&mut self.answer, Answer::Done) {
                Answer::Body(body) => body,
                _ => return Ok(0),
            };
            let part = self.part(context, &mut body, None)?;
            match part {
                Some(data) if !body.is_end_stream() => {
                    (self.rest, self.answer) = (data, Answer::Body(body));
                }
                part => {
                    self.rest = part.unwrap_or_default();
                    self.give_back();
                }
            }
        }
    }

    /// For a push it waits for the end of the answer, because hooks may still run.
    fn end(&mut self, context: &CallContext) -> Result<(), Failure> {
        // Git may not read the answer to what it wrote, as for a push that the server
        // makes no report of.
        if let Answer::Unasked = self.answer
            && !self.request.is_empty()
        {
            self.post(context)?;
        }
        let pushes = self.service == Service::ReceivePack;
        if pushes {
            self.judge(context)?;
        }
        let mut body = match std::mem::replace(&mut self.answer, Answer::Done) {
            // Nothing was sent on it.
            Answer::Unasked => {
                self.give_back();
                return Ok(());
            }
            Answer::Unjudged(response) if response.status() == 200 => response.into_body(),
            Answer::Unjudged(_) | Answer::Done => return Ok(()),
            Answer::Body(body) => body,
        };
        if pushes {
            let late = "the server did not end its answer to the push in time";
            let stall = Stall::new(Some(self.limits.work), late);
            while self.part(context, &mut body, Some(&stall))?.is_some() {
                stall.moved();
            }
            self.give_back();
        } else if self.collect(context, &mut body, REST)?.is_some() {
            self.give_back();
        }
        Ok(())
    }

    /// Makes one call, unless the exchange is over, and ends it if that fails.
    fn call<T>(
        &mut self,
        context: &CallContext,
        act: impl FnOnce(&mut Self) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        if self.over {
            return Err(over());
        }
        let started = Instant::now();
        let result = context.check().and_then(|()| act(self));
        self.report.transferring += started.elapsed();
        if result.is_err() {
            (self.over, self.lease, self.answer) = (true, None, Answer::Done);
        }
        result
    }
}

fn refusal(status: u16) -> Failure {
    let (kind, text) = match status {
        200 => (FailureKind::Protocol, "no Git repository answers there"),
        300..=399 => (
            FailureKind::Protocol,
            "the server redirects to another address, which gwz does not follow yet",
        ),
        401 | 403 => (
            FailureKind::SignInRefused,
            "the server asks for a sign-in, which gwz does not do over HTTP yet",
        ),
        407 => (
            FailureKind::ProxyRefused,
            "the proxy asks for a user name and password, or does not accept those of its setting",
        ),
        404 | 410 => (
            FailureKind::ServerRefused,
            "the server says that the repository is not found",
        ),
        429 | 503 => (FailureKind::Busy, "the server is too busy; try again later"),
        _ => {
            let text = format!("the server refused the request with status {status}");
            return Failure::new(FailureKind::ServerRefused, text);
        }
    };
    Failure::new(kind, text)
}

impl Exchange for Started {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.call(context, |this| this.take(context, buffer))
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.call(context, |this| {
            if !matches!(this.answer, Answer::Unasked) {
                let text = "a request was written after it had been sent";
                return Err(Failure::new(FailureKind::Protocol, text));
            }
            if data.len() > HELD - this.request.len() {
                let text = "the request is too long for now: gwz sends at most 1 MiB over HTTP";
                return Err(Failure::new(FailureKind::Protocol, text));
            }
            this.request.extend_from_slice(data);
            Ok(())
        })
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        self.call(context, |this| this.end(context))?;
        (self.over, self.lease) = (true, None);
        Ok(())
    }

    fn report(&self) -> Report {
        self.report.clone()
    }
}
