//! One service of Git: a list, or one round of a transfer. It takes more than one
//! request where the server asks for a sign-in, redirects, or the request is long.

use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use gwz_connect::{
    CallContext, Choice, Exchange, Failure, FailureKind, IdentityKind, NameAlone, Proxy, Redirects,
    RefusedSession, Report, Service, SignInRules, Stall,
};
use gwz_git_url::{Address, Kind};
use gwz_pool::{Key, Lease, Pool};
use gwz_proxy::{Hop, Proxies};
use hyper::body::{Body as _, Incoming};
use hyper::header::HeaderValue;
use hyper::{Method, Request, Response, header};
use socket2::SockRef;

use crate::auth::{self, Scope, Token, holds, offers};
use crate::body::Body;
use crate::dial::{Dial, LATE};
use crate::link::drive;
use crate::session::{self, Signed};
use crate::upload::Upload;
use crate::{Http, Limits, Memory, Warn, redirect};

/// The most of a request that is held.
pub(crate) const HELD: usize = 1 << 20;
/// The most of an unread answer that is read so that its connection can serve again,
/// how long the server may be silent meanwhile, and how long it may take in all.
pub(crate) const REST: usize = 64 * 1024;
const WAIT: Duration = Duration::from_millis(100);
const DRAIN: Duration = Duration::from_millis(300);
/// The longest request after which a connection serves again. A server may answer
/// before it has taken all of a request, and nothing tells how much of one still waits
/// to leave the machine, where the next request would wait behind it.
const SPENT: usize = 64 * 1024;
/// The most of a server's words about a refusal that is read.
const WORDS: usize = 4096;

const STOPPED: &str = "the server refused the account that you are signed in to Windows with. It \
     takes a password too: to have the Git credential helper asked for it, put your user name in \
     the address, as in https://NAME@HOST/, or set https.refusedWindowsSession to askHelper in \
     ~/.gwz.conf/config";

/// What decides about a proxy: what the surroundings name, and the configuration.
type Ways = (Proxies, Option<Proxy>);

/// Where the requests of an exchange go.
#[derive(Clone)]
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

impl Target {
    pub(crate) fn new(address: &Address, limit: NonZeroUsize) -> Result<Self, Failure> {
        let no_host = || Failure::new(FailureKind::Unreachable, "the address names no host");
        let host = address.host().ok_or_else(no_host)?;
        let (scheme, usual) = match address.kind() {
            Kind::Https => ("https", 443),
            _ => ("http", 80),
        };
        let port = address.port().unwrap_or(usual);
        let mut authority = match host.contains(':') {
            true => format!("[{host}]"),
            false => host.to_owned(),
        };
        if port != usual {
            authority = format!("{authority}:{port}");
        }
        Ok(Self {
            key: Key {
                scheme,
                user: None,
                host: host.to_owned(),
                port,
                identity: String::new(),
            },
            authority,
            // A fragment is for whoever shows a page, and is not sent.
            base: address
                .path()
                .split('#')
                .next()
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_owned(),
            limit,
            via: None,
        })
    }

    /// The same, by the way that `proxies` and the proxy of the configuration give it.
    fn routed(mut self, (proxies, configured): &Ways) -> Result<Self, Failure> {
        let (secure, host) = (self.key.scheme == "https", &self.key.host);
        self.via = gwz_proxy::choose(proxies, configured.as_ref(), secure, host)?;
        // No connection is shared between two ways to a host.
        let identity = self.via.as_ref().map(|hop| hop.identity.clone());
        self.key.identity = identity.unwrap_or_default();
        Ok(self)
    }

    /// Whether a password for this address may go to `other`: to the same scheme, host
    /// and port, or to the same host over TLS.
    fn trusts(&self, other: &Self) -> bool {
        let (own, other) = (&self.key, &other.key);
        let same = (own.scheme, own.port) == (other.scheme, other.port);
        own.host == other.host && (same || other.scheme == "https")
    }
}

/// Where the answer is.
pub(crate) enum Answer {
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
    pub(crate) memory: Arc<Memory>,
    pub(crate) limits: Limits,
    version: String,
    redirects: Redirects,
    ways: Ways,
    /// The address's own target, which decides where a password may go.
    home: Target,
    pub(crate) target: Target,
    /// Set once a redirect has led where no password may go: then nothing is signed in to.
    led_away: bool,
    rules: SignInRules,
    warn: Option<Warn>,
    /// The user name in the address.
    user: Option<String>,
    /// The sign-in that the address itself holds.
    own: Option<Arc<Token>>,
    /// The sign-in chosen after a refusal.
    offered: Option<Arc<Token>>,
    /// The sign-in that went with the request last sent.
    pub(crate) sent: Option<Arc<Token>>,
    service: Service,
    /// Gone once the exchange is over, or the answer is.
    pub(crate) lease: Option<Lease<Dial>>,
    pub(crate) request: Vec<u8>,
    /// Set when the request last sent was too long for its connection to serve again.
    pub(crate) long: bool,
    /// The request that is sent in chunks.
    pub(crate) upload: Option<Upload>,
    pub(crate) answer: Answer,
    /// What has arrived of the answer and was not read.
    rest: Bytes,
    over: bool,
    report: Report,
}

/// Borrows a connection, and for a list sends the request, signs in and follows
/// redirects until there is a head of an answer. What that says is for the first read
/// to tell.
pub(crate) fn open(
    http: &Http,
    context: &CallContext,
    address: &Address,
    service: Service,
    choice: &Choice,
    report: &mut Report,
) -> Result<Started, Failure> {
    let ways = (http.settings.proxies.clone(), choice.proxy.clone());
    let limit = choice.per_host.unwrap_or(NonZeroUsize::MAX);
    let home = Target::new(address, limit)?.routed(&ways)?;
    let rules = http.rules()?;
    let (user, password) = (address.user(), address.password());
    let own = match rules.name_alone {
        NameAlone::Try => user.or(password),
        NameAlone::AskHelper => password,
    };
    let own = own.map(|_| Arc::new(Token::of_address(user, password)));
    let mut started = Started {
        pool: Arc::clone(&http.pool),
        memory: Arc::clone(&http.memory),
        limits: http.settings.limits,
        version: http.settings.version.clone(),
        redirects: choice.redirects,
        ways,
        target: home.clone(),
        home,
        led_away: false,
        rules,
        warn: http.warn.clone(),
        user: address.user().map(str::to_owned),
        own,
        offered: None,
        sent: None,
        service,
        lease: None,
        request: Vec::new(),
        long: false,
        upload: None,
        answer: Answer::Unasked,
        rest: Bytes::new(),
        over: false,
        report: Report::default(),
    };
    let done = started.follow_earlier();
    let done = done.and_then(|()| started.begin(context));
    *report = started.report.clone();
    done.map(|()| started)
}

/// Why a request got no answer.
pub(crate) struct Lost {
    pub(crate) failure: Failure,
    /// None of it was sent.
    unsent: bool,
    /// Nothing of an answer had arrived.
    unheard: bool,
}

pub(crate) fn lost(error: hyper::Error) -> Failure {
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

pub(crate) fn over() -> Failure {
    let text = "the exchange with the server is over";
    Failure::new(FailureKind::Protocol, text)
}

pub(crate) fn cut_off() -> Failure {
    let text = "the connection to the server was lost";
    Failure::new(FailureKind::ConnectionLost, text)
}

impl Started {
    pub(crate) fn lists(&self) -> bool {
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

    fn content_type(&self) -> String {
        let what = if self.lists() {
            "advertisement"
        } else {
            "result"
        };
        format!("application/x-{}-{what}", self.name())
    }

    /// Goes where an earlier list of this address was led.
    fn follow_earlier(&mut self) -> Result<(), Failure> {
        if self.redirects != Redirects::Follow {
            return Ok(());
        }
        let moved = self.memory.moved.lock();
        let moved = moved.unwrap_or_else(PoisonError::into_inner);
        if let Some((target, led_away)) = moved.get(&self.scope_of(&self.home)) {
            let limit = self.target.limit;
            // Another repository may name another proxy.
            (self.target, self.led_away) = (target.clone().routed(&self.ways)?, *led_away);
            self.target.limit = limit;
        }
        Ok(())
    }

    /// What a sign-in at `target` is good for. That of the address itself is also what
    /// a redirect of its list is kept by.
    fn scope_of(&self, target: &Target) -> Scope {
        let key = &target.key;
        Scope {
            scheme: key.scheme,
            host: key.host.clone(),
            port: key.port,
            path: target.base.clone(),
            user: self.user.clone(),
            push: matches!(
                self.service,
                Service::ReceivePackList | Service::ReceivePack
            ),
        }
    }

    fn scope(&self) -> Scope {
        self.scope_of(&self.target)
    }

    /// Whether a password may go where the requests go now.
    fn may_sign_in(&self) -> bool {
        !self.led_away && self.home.trusts(&self.target)
    }

    /// The proxy that is not tunnelled through, and is told the whole address.
    fn forwarder(&self) -> Option<&Hop> {
        let via = self.target.via.as_ref();
        via.filter(|_| self.target.key.scheme == "http")
    }

    /// The server refused `sent`.
    pub(crate) fn refused(&self, sent: &Arc<Token>) -> Failure {
        self.memory.signins.refused(&self.scope(), sent)
    }

    /// What to send with a request: what this exchange chose, or what was taken before.
    pub(crate) fn token(&self) -> Option<Arc<Token>> {
        if !self.may_sign_in() {
            return None;
        }
        let known = || {
            let signins = &self.memory.signins;
            let taken = signins.remembered(&self.scope(), self.own.as_ref())?;
            // Accepted on another way there: see `sign_in`.
            let session = taken.session.is_some() && self.forwarder().is_some();
            (!session).then_some(taken)
        };
        self.offered.clone().or_else(known)
    }

    fn begin(&mut self, context: &CallContext) -> Result<(), Failure> {
        if self.lists() {
            let response = self.ask(context, None, true)?;
            self.answer = Answer::Unjudged(response);
            return Ok(());
        }
        self.borrow(context)
    }

    /// Sends a request that can be sent again — a list, one that is held whole, or the
    /// request of nothing before a long one — until the server does not refuse it for
    /// want of a sign-in, and follows the redirects of a list. `harmless` is one that may
    /// go out again also when the server may have had it.
    pub(crate) fn ask(
        &mut self,
        context: &CallContext,
        body: Option<&Bytes>,
        harmless: bool,
    ) -> Result<Response<Incoming>, Failure> {
        // When the server first refused: the sign-in's one deadline begins there.
        let mut since = None;
        let result = self.rounds(context, body, harmless, &mut since);
        if let Some(since) = since {
            self.report.signing_in += since.elapsed();
        }
        result
    }

    fn rounds(
        &mut self,
        context: &CallContext,
        body: Option<&Bytes>,
        harmless: bool,
        since: &mut Option<Instant>,
    ) -> Result<Response<Incoming>, Failure> {
        let mut redirects = 0;
        let limit = self.limits.sign_in;
        let bounded = |since: Option<Instant>| {
            since.map_or_else(
                || context.clone(),
                |since| context.with_deadline(since + limit),
            )
        };
        loop {
            // What the server does with a request that it takes is no part of a sign-in.
            let call = &bounded(since.filter(|_| harmless));
            self.sent = self.token();
            let response = self.once(call, body, harmless);
            let response = response.map_err(|failure| late(context, call, failure))?;
            let status = response.status().as_u16();
            match status {
                401 => {
                    since.get_or_insert_with(Instant::now);
                    let call = &bounded(*since);
                    self.sign_in(context, call, response)
                        .map_err(|failure| late(context, call, failure))?;
                }
                301 | 302 | 303 | 307 | 308
                    if body.is_none() && self.redirects == Redirects::Follow =>
                {
                    redirects += 1;
                    if redirects > redirect::MOST {
                        let text = "the server redirects too many times";
                        return Err(Failure::new(FailureKind::Protocol, text));
                    }
                    self.redirected(call, response)?;
                }
                _ => {
                    if status == 200 {
                        self.taken(&response, redirects > 0);
                    }
                    return Ok(response);
                }
            }
        }
    }

    /// Answers a 401: chooses what to send next, or says why nothing is.
    fn sign_in(
        &mut self,
        caller: &CallContext,
        bounded: &CallContext,
        response: Response<Incoming>,
    ) -> Result<(), Failure> {
        let basic = offers(response.headers(), "Basic").next().is_some();
        let session = session::offered(response.headers());
        let words = self.words(bounded, response)?;
        let told = |failure: Failure| match &words {
            Some(words) => failure.with_server_words(words),
            None => failure,
        };
        let refused = |text| told(Failure::new(FailureKind::SignInRefused, text));
        if !self.may_sign_in() {
            let text = "the server redirects to another address, where gwz signs in to nobody; \
                        set the remote to that address with `git remote set-url`";
            return Err(refused(text));
        }
        let scope = self.scope();
        if let Some(sent) = self.sent.clone() {
            let failure = self.memory.signins.refused(&scope, &sent);
            // As the released gwz: after what the address holds a helper has its turn. After
            // the Windows session, the user's rules say below.
            if !basic || !matches!(sent.kind, IdentityKind::Password | IdentityKind::Session) {
                return Err(told(failure));
            }
        }
        // As the released gwz: before a helper. A proxy that passes requests on may use one
        // connection to the server for many people.
        let password = self.own.as_ref().is_some_and(|own| own.has_password());
        let named = password || (basic && self.user.is_some());
        let usable = self.memory.sessions.is_some() && self.forwarder().is_none();
        if usable && !named {
            match (self.memory.signins.refused_session(&scope), session) {
                (Some(before), _) if !basic => return Err(told(before.refusal())),
                (Some(_), _) if self.rules.refused_session == RefusedSession::Stop => {
                    return Err(refused(self.stopped()));
                }
                (None, Some(package)) => {
                    self.offered = Some(Arc::new(Token::of_session(package)));
                    return Ok(());
                }
                _ => {}
            }
        }
        if !basic {
            return Err(refused(match session.filter(|_| usable) {
                Some(_) => {
                    "the server takes only the account that you are signed in to Windows with; \
                     to use it, take the password out of the address"
                }
                None => "the server asks for a way to sign in that gwz does not have here",
            }));
        }
        // As Git, for where the password goes and not for where a redirect came from.
        let (to, own) = (&self.target, self.own.as_ref());
        let address = format!("{}://{}{}", to.key.scheme, to.authority, to.base);
        let signins = &self.memory.signins;
        let token = signins.offer(caller, bounded, &scope, &address, own);
        let token = token.map_err(told)?;
        self.offered = Some(token);
        Ok(())
    }

    /// The server refused the Windows session, and no helper is asked for a password. A
    /// clone may pass over a repository that refuses it, so this is also told at once.
    fn stopped(&self) -> &'static str {
        let server = &self.target.authority;
        let mut told = self.memory.warned.lock();
        let told = told.as_mut().unwrap_or_else(|poisoned| poisoned.get_mut());
        if let Some(warn) = &self.warn
            && told.insert(format!("session at {server}"))
        {
            warn(&format!("{server}: {STOPPED}"));
        }
        STOPPED
    }

    /// What a server said about a request it did not take, if that may be shown: short
    /// plain text that repeats nothing of the sign-in. Nothing is shown that a proxy with
    /// a sign-in of its own passes on, for it may have written it. The answer is read out,
    /// so that its connection can serve the next request, or else the connection is closed.
    pub(crate) fn words(
        &mut self,
        context: &CallContext,
        response: Response<Incoming>,
    ) -> Result<Option<Vec<u8>>, Failure> {
        let kind = response.headers().get(header::CONTENT_TYPE);
        let plain = kind.is_some_and(|kind| kind.as_bytes().starts_with(b"text/plain"));
        let most = if plain { WORDS } else { REST };
        let words = self.collect(context, &mut response.into_body(), most)?;
        match words {
            Some(_) => self.give_back(),
            None => self.lease = None,
        }
        let user = self.user.as_deref().unwrap_or_default();
        let forwarder = self.forwarder();
        let quoted = plain && forwarder.is_none_or(|hop| hop.sign_in.is_none());
        let shown = |words: &Vec<u8>| {
            let mut known = self.sent.iter().chain(&self.own);
            let repeats = known.any(|token| token.shown_in(words));
            quoted && !repeats && !holds(words, user.as_bytes())
        };
        Ok(words.filter(shown))
    }

    /// The server has taken a request.
    fn taken(&mut self, response: &Response<Incoming>, led: bool) {
        if let Some(token) = &self.sent {
            self.memory.signins.accepted(&self.scope(), token);
        }
        if led && self.expected(response) {
            let moved = self.memory.moved.lock();
            let mut moved = moved.unwrap_or_else(PoisonError::into_inner);
            moved.insert(
                self.scope_of(&self.home),
                (self.target.clone(), self.led_away),
            );
        }
    }

    /// Takes the target that a redirect of a list names.
    fn redirected(
        &mut self,
        context: &CallContext,
        response: Response<Incoming>,
    ) -> Result<(), Failure> {
        let location = response.headers().get(header::LOCATION);
        let location = location.and_then(|place| place.to_str().ok());
        let location = location.map(str::to_owned);
        self.words(context, response)?;
        let location = location.ok_or_else(|| {
            let text = "the server redirects and does not say where to";
            Failure::new(FailureKind::Protocol, text)
        })?;
        let tail = format!("/info/refs?service={}", self.name());
        let target = redirect::follow(&self.target, &location, &tail, self.target.limit)?;
        // Another host may have another proxy, or none.
        let target = target.routed(&self.ways)?;
        self.led_away |= !self.home.trusts(&target);
        (self.target, self.offered) = (target, None);
        // The next request may go to another host.
        self.lease = None;
        Ok(())
    }

    /// One request and the head of its answer. It goes out again, on another
    /// connection, only if nothing of an answer came and it is harmless, or if none of it
    /// left.
    fn once(
        &mut self,
        context: &CallContext,
        body: Option<&Bytes>,
        harmless: bool,
    ) -> Result<Response<Incoming>, Failure> {
        let mut again = true;
        loop {
            let ready = self.ready(context).and_then(|answered| match answered {
                Some(response) => Ok(Err(response)),
                None => Ok(Ok(self.authorization(context)?)),
            });
            let lost = match ready {
                Ok(Err(response)) => return Ok(response),
                Ok(Ok(authorization)) => match self.send(context, body, authorization) {
                    Ok(response) => return Ok(response),
                    Err(lost) => lost,
                },
                Err(failure) => Lost {
                    failure,
                    unsent: true,
                    unheard: true,
                },
            };
            let repeatable = if harmless { lost.unheard } else { lost.unsent };
            if !again || !repeatable || lost.failure.kind() != FailureKind::ConnectionLost {
                return Err(lost.failure);
            }
            context.check()?;
            (again, self.lease) = (false, None);
        }
    }

    /// Has a connection that can be used: it may have been idle since it was borrowed,
    /// and died then. It is signed in here if [`sent`](Self::sent) wants that, which may
    /// give the answer already.
    pub(crate) fn ready(
        &mut self,
        context: &CallContext,
    ) -> Result<Option<Response<Incoming>>, Failure> {
        let usable = match self.lease.as_deref_mut() {
            Some(conn) => conn.usable(context)?,
            None => false,
        };
        if !usable {
            self.lease = None;
            self.borrow(context)?;
        }
        let signed = self.lease.as_deref().map(|conn| conn.signed);
        match self.sent.as_ref().and_then(|token| token.session) {
            Some(package) if signed == Some(Signed::No) => {
                let limited = context.with_deadline(Instant::now() + self.limits.sign_in);
                let joined = self.join(&limited, package);
                joined.map_err(|failure| late(context, &limited, failure))
            }
            _ => Ok(None),
        }
    }

    /// What the next request shows for the sign-in of [`sent`](Self::sent).
    pub(crate) fn authorization(
        &self,
        context: &CallContext,
    ) -> Result<Option<HeaderValue>, Failure> {
        let Some(token) = &self.sent else {
            return Ok(None);
        };
        match token.session {
            Some(package) => self.token_for_each(context, package),
            None => Ok(token.header()),
        }
    }

    /// Borrows a connection that is open. One that the server has closed while it was
    /// idle is closed here too, and another takes its place.
    fn borrow(&mut self, context: &CallContext) -> Result<(), Failure> {
        let (mut key, limit) = (self.target.key.clone(), self.target.limit);
        // A connection that the session has signed in serves nobody else, and no other
        // operation.
        if self.token().is_some_and(|token| token.session.is_some()) {
            let operation = self.memory.operation;
            key.identity += &format!(" with the Windows session, operation {operation}");
        }
        loop {
            let borrowed = self.pool.borrow(&key, &self.target.via, limit, context);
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
    pub(crate) fn send(
        &mut self,
        context: &CallContext,
        body: Option<&Bytes>,
        authorization: Option<HeaderValue>,
    ) -> Result<Response<Incoming>, Lost> {
        let whole = Body::Whole(body.cloned().unwrap_or_default());
        let request = self.request(body.is_none(), whole, authorization);
        let request = request.map_err(|failure| Lost {
            failure,
            unsent: false,
            unheard: false,
        })?;
        self.long = body.is_some_and(|body| body.len() > SPENT);
        if let Some(token) = &self.sent {
            self.report.identity = Some(token.kind);
        }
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

    /// The request as Git would make it. No user name or password is in its address.
    pub(crate) fn request(
        &self,
        list: bool,
        body: Body,
        authorization: Option<HeaderValue>,
    ) -> Result<Request<Body>, Failure> {
        let (name, base) = (self.name(), &self.target.base);
        let forwarder = self.forwarder();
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
        if let Some(value) = authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        if let Some(authorization) = forwarder.and_then(auth::at_proxy) {
            builder = builder.header(header::PROXY_AUTHORIZATION, authorization);
        }
        // Git writes the service behind what the address may have of a query.
        let mark = if base.contains('?') { '&' } else { '?' };
        let builder = match list {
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
        builder.body(body).map_err(|_| {
            let text = "the address has a host or a path that cannot be sent to a server";
            Failure::new(FailureKind::BadSetting, text)
        })
    }

    /// Sends the request of a transfer that is held whole. A sign-in repeats it, for the
    /// server has then done nothing with it.
    fn post(&mut self, context: &CallContext) -> Result<(), Failure> {
        let body = Bytes::copy_from_slice(&self.request);
        let response = self.ask(context, Some(&body), false)?;
        self.answer = Answer::Unjudged(response);
        Ok(())
    }

    /// Sends what is left of the request and takes the head of the answer.
    fn sent(&mut self, context: &CallContext) -> Result<(), Failure> {
        match (&self.answer, self.upload.is_some()) {
            (Answer::Unasked, true) => self.complete(context),
            (Answer::Unasked, false) => self.post(context),
            _ => Ok(()),
        }
    }

    /// The failure that the head of an answer which is no good is told as.
    pub(crate) fn refuse(
        &mut self,
        context: &CallContext,
        response: Response<Incoming>,
    ) -> Result<Failure, Failure> {
        let status = response.status().as_u16();
        let failure = refusal(status);
        Ok(match self.words(context, response)? {
            // What a proxy says about who may use it is not passed on.
            Some(words) if status != 407 => failure.with_server_words(&words),
            _ => failure,
        })
    }

    /// Whether the answer is the one that the request asks for.
    fn expected(&self, response: &Response<Incoming>) -> bool {
        let kind = response.headers().get(header::CONTENT_TYPE);
        let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
        // Without what may follow the type, such as a character set.
        let bare = kind.split(';').next().unwrap_or_default().trim();
        response.status() == 200 && bare.eq_ignore_ascii_case(&self.content_type())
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
        if self.expected(&response) {
            self.answer = Answer::Body(response.into_body());
            return Ok(());
        }
        Err(self.refuse(context, response)?)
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
    pub(crate) fn collect(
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
        if let Some(lease) = self.lease.take()
            && lease.open()
            && lease.signed != Signed::Begun
            && !self.long
        {
            lease.clean();
        }
    }

    fn take(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.sent(context)?;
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
        // The caller need not have read the answer to what it wrote.
        if self.upload.is_some() || !self.request.is_empty() {
            self.sent(context)?;
        }
        let pushes = self.service == Service::ReceivePack;
        if pushes {
            self.judge(context)?;
            // Without all of the request the server cannot have carried it out.
            let upload = self.upload.as_ref();
            if upload.is_some_and(|upload| !upload.feed.taken()) {
                return Err(cut_off());
            }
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
            self.upload = None;
        }
        result
    }
}

/// `failure`, or that the sign-in took too long where it is only the sign-in's own
/// deadline that has passed.
fn late(caller: &CallContext, bounded: &CallContext, failure: Failure) -> Failure {
    if bounded.check().is_err() && caller.check().is_ok() {
        return Failure::new(FailureKind::TimedOut, "signing in took too long");
    }
    failure
}

fn refusal(status: u16) -> Failure {
    let (kind, text) = match status {
        200 => (FailureKind::Protocol, "no Git repository answers there"),
        300..=399 => (
            FailureKind::Protocol,
            "the server redirects to another address, and gwz does not follow that here",
        ),
        401 => (
            FailureKind::SignInRefused,
            "the server asked for a sign-in in the middle of a request, which gwz does not \
             send twice",
        ),
        403 => (
            FailureKind::ServerRefused,
            "the server refused access to the repository (403); the account may lack the right",
        ),
        407 => (
            FailureKind::ProxyRefused,
            "the proxy asks for a user name and password, or does not accept those of its setting",
        ),
        404 | 410 => (
            FailureKind::ServerRefused,
            "the server says that the repository is not found",
        ),
        451 => (
            FailureKind::ServerRefused,
            "the server may not give the repository, for legal reasons (451)",
        ),
        408 | 425 | 429 | 503 => (FailureKind::Busy, "the server is too busy; try again later"),
        // Not a no to who asks, after which a clone leaves out a private repository.
        _ => {
            let text = format!("the server could not do the request (status {status})");
            return Failure::new(FailureKind::Protocol, text);
        }
    };
    Failure::new(kind, text)
}

impl Exchange for Started {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        self.call(context, |this| this.take(context, buffer))
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.call(context, |this| this.put(context, data))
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
