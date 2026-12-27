//! Basic sign-in: what an address or a credential helper gives, asked only after the
//! server has refused, and remembered for the later requests of the same command.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use gwz_connect::{CallContext, Failure, FailureKind, IdentityKind, Stall, within};
use gwz_credentials::{Answer, Answers, HelperError, Purpose};
use gwz_process::Program;
use gwz_proxy::Hop;
use gwz_winauth::Package;
use hyper::header::{self, HeaderMap, HeaderValue};
use tokio::sync::oneshot;

use crate::Git;
use crate::dial::LATE;

/// What one accepted answer is good for, and no other.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Scope {
    /// The origin, where the requests go.
    pub(crate) scheme: &'static str,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The repository's path, where the requests go.
    pub(crate) path: String,
    pub(crate) user: Option<String>,
    pub(crate) push: bool,
}

/// An `Authorization` header and whom it came from. It is wiped when dropped. That of the
/// user's Windows session has no header, for it signs in a connection.
pub(crate) struct Token {
    header: Vec<u8>,
    pub(crate) session: Option<Package>,
    /// The user name and the password, which no text of gwz may repeat.
    parts: [Vec<u8>; 2],
    pub(crate) kind: IdentityKind,
    answer: Option<Arc<Answer>>,
}

impl Token {
    fn new(user: &str, password: &str, kind: IdentityKind, answer: Option<Arc<Answer>>) -> Self {
        let header = basic(user, password);
        let parts = [user, password].map(|part| part.as_bytes().to_vec());
        Self {
            header,
            session: None,
            parts,
            kind,
            answer,
        }
    }

    /// The user and password that an address holds, or the user alone, which may be a token.
    pub(crate) fn of_address(user: Option<&str>, password: Option<&str>) -> Self {
        let [user, password] = [user, password].map(Option::unwrap_or_default);
        Self::new(user, password, IdentityKind::Password, None)
    }

    pub(crate) fn has_password(&self) -> bool {
        !self.parts[1].is_empty()
    }

    /// The user's Windows session.
    pub(crate) fn of_session(package: Package) -> Self {
        Self {
            header: Vec::new(),
            session: Some(package),
            parts: Default::default(),
            kind: IdentityKind::Session,
            answer: None,
        }
    }

    /// The header to send, which no `Debug` of a request shows.
    pub(crate) fn header(&self) -> Option<HeaderValue> {
        let mut value = HeaderValue::from_bytes(&self.header).ok()?;
        value.set_sensitive(true);
        Some(value)
    }

    /// Whether a text of the server's repeats any of the sign-in.
    pub(crate) fn shown_in(&self, text: &[u8]) -> bool {
        let header = self.header.get(b"Basic ".len()..).unwrap_or_default();
        let parts = self.parts.iter().map(Vec::as_slice);
        parts.chain([header]).any(|part| holds(text, part))
    }

    fn refusal(&self) -> Failure {
        Failure::new(FailureKind::SignInRefused, self.refused())
    }

    fn refused(&self) -> String {
        match self.kind {
            IdentityKind::Password if self.has_password() => {
                "the server refused the user name and password in the address".to_owned()
            }
            IdentityKind::Password => {
                "the server refused the user name in the address without a password".to_owned()
            }
            IdentityKind::Session => {
                "the server refused the account that you are signed in to Windows with; if it takes \
                 a password too, put your user name in the address, as in https://NAME@HOST/, \
                 and the Git credential helper is asked for it"
                    .to_owned()
            }
            _ => HelperError::Refused.to_string(),
        }
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        wipe(&mut self.header);
        self.parts.iter_mut().for_each(|part| wipe(part));
    }
}

/// Whether `text` holds `part`. A part of one or two bytes is in any text by chance.
pub(crate) fn holds(text: &[u8], part: &[u8]) -> bool {
    part.len() > 2 && text.windows(part.len()).any(|window| window == part)
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// What signs in with Basic: the value of a header.
pub(crate) fn basic(user: &str, password: &str) -> Vec<u8> {
    let mut pair = format!("{user}:{password}").into_bytes();
    let mut header = b"Basic ".to_vec();
    encode(&pair, &mut header);
    wipe(&mut pair);
    header
}

/// What signs in at the proxy `hop`, which no `Debug` shows.
pub(crate) fn at_proxy(hop: &Hop) -> Option<HeaderValue> {
    let (user, password) = hop.sign_in.as_ref()?;
    let mut value = HeaderValue::from_bytes(&basic(user, password)).ok()?;
    value.set_sensitive(true);
    Some(value)
}

const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 with padding, appended to `to`.
pub(crate) fn encode(bytes: &[u8], to: &mut Vec<u8>) {
    for three in bytes.chunks(3) {
        let byte = |at: usize| u32::from(three.get(at).copied().unwrap_or(0));
        let all = byte(0) << 16 | byte(1) << 8 | byte(2);
        for at in 0..4 {
            match at <= three.len() {
                true => to.push(SET[(all >> (18 - 6 * at) & 63) as usize]),
                false => to.push(b'='),
            }
        }
    }
}

/// The bytes of a text that [`encode`] makes.
pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let end = text.iter().rposition(|&byte| byte != b'=');
    let text = &text[..end.map_or(0, |end| end + 1)];
    let mut bytes = Vec::new();
    for four in text.chunks(4) {
        let place = |byte: &u8| SET.iter().position(|one| one == byte);
        let all = four
            .iter()
            .try_fold(0, |all, byte| Some(all << 6 | place(byte)? as u32))?;
        let all = (all << (6 * (4 - four.len()))).to_be_bytes();
        bytes.extend_from_slice(&all[1..four.len()]);
    }
    Some(bytes)
}

/// What stands behind `scheme` in each offer of it in the server's `WWW-Authenticate`
/// headers.
pub(crate) fn offers<'a>(
    headers: &'a HeaderMap,
    scheme: &'a str,
) -> impl Iterator<Item = &'a [u8]> {
    let offered = headers.get_all(header::WWW_AUTHENTICATE).iter();
    // A realm is text for people, and need not be ASCII.
    let parts = offered.flat_map(|value| value.as_bytes().split(|byte| *byte == b','));
    parts.filter_map(move |part| {
        let part = part.trim_ascii();
        let word = part.split(u8::is_ascii_whitespace).next()?;
        let same = word.eq_ignore_ascii_case(scheme.as_bytes());
        same.then(|| part[word.len()..].trim_ascii())
    })
}

/// Does `work`, which may take long and cannot be stopped, on a thread of its own, and
/// waits for it only as long as `context` allows.
pub(crate) fn aside<T: Send + 'static>(
    name: &str,
    context: &CallContext,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let (done, answer) = oneshot::channel();
    let spawned = thread::Builder::new().name(name.into()).spawn(move || {
        let _ = done.send(work());
    });
    spawned.map_err(broke_down)?;
    within(context, &Stall::new(None, LATE), answer)?.map_err(broke_down)
}

/// What the server said to the sign-ins of one scope: taken, or refused for good.
#[derive(Default)]
struct Kept {
    accepted: Option<Arc<Token>>,
    refused: Vec<Arc<Token>>,
}

impl Kept {
    fn has_refused(&self, token: &Token) -> bool {
        let mut refused = self.refused.iter();
        refused.any(|before| before.header == token.header)
    }
}

/// The answers of one command, which the clones of a connector share.
pub(crate) struct SignIns {
    answers: Arc<Answers>,
    git: Git,
    kept: Mutex<HashMap<Scope, Kept>>,
}

impl SignIns {
    pub(crate) fn new(git: Git, answers: Answers) -> Self {
        Self {
            answers: Arc::new(answers),
            git,
            kept: Mutex::default(),
        }
    }

    fn kept(&self) -> std::sync::MutexGuard<'_, HashMap<Scope, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What to send at once, where a sign-in was accepted before: that one, but for an
    /// address with a password its `own`, unless that was refused.
    pub(crate) fn remembered(&self, scope: &Scope, own: Option<&Arc<Token>>) -> Option<Arc<Token>> {
        let kept = self.kept();
        let kept = kept.get(scope)?;
        let taken = kept.accepted.as_ref()?;
        let own = own.filter(|own| own.has_password() && !kept.has_refused(own));
        Some(Arc::clone(own.unwrap_or(taken)))
    }

    pub(crate) fn accepted(&self, scope: &Scope, token: &Arc<Token>) {
        let mut kept = self.kept();
        let kept = kept.entry(scope.clone()).or_default();
        if !kept.has_refused(token) {
            kept.accepted = Some(Arc::clone(token));
        }
    }

    /// The server refused `token`: it is not sent for `scope` again, and no helper is
    /// asked for it again. Gives the failure to tell.
    pub(crate) fn refused(&self, scope: &Scope, token: &Arc<Token>) -> Failure {
        if let Some(answer) = &token.answer {
            self.answers.refused(answer);
        }
        let mut kept = self.kept();
        let kept = kept.entry(scope.clone()).or_default();
        kept.accepted.take_if(|taken| taken.header == token.header);
        if !kept.has_refused(token) {
            kept.refused.push(Arc::clone(token));
        }
        token.refusal()
    }

    /// What to send to a server that has refused a request: that of the address, and once
    /// this is refused, what the helpers answer for `address`. Git does the same for a user
    /// name alone, but asks no helper after a password of the address.
    ///
    /// `caller` is the caller's own context, which a helper runs under; `bounded` ends
    /// the wait also when the sign-in as a whole has taken too long.
    pub(crate) fn offer(
        &self,
        caller: &CallContext,
        bounded: &CallContext,
        scope: &Scope,
        address: &str,
        own: Option<&Arc<Token>>,
    ) -> Result<Arc<Token>, Failure> {
        let before = |own: &&Arc<Token>| {
            let kept = self.kept();
            kept.get(scope).is_some_and(|kept| kept.has_refused(own))
        };
        match (own, own.filter(before)) {
            (Some(own), None) => Ok(Arc::clone(own)),
            (_, refused) => {
                let token = self.ask(caller, bounded, scope, address, refused)?;
                self.not_refused(scope, Arc::new(token))
            }
        }
    }

    /// `token`, unless the server has refused it before.
    pub(crate) fn not_refused(
        &self,
        scope: &Scope,
        token: Arc<Token>,
    ) -> Result<Arc<Token>, Failure> {
        match self.kept().get(scope) {
            Some(kept) if kept.has_refused(&token) => Err(token.refusal()),
            _ => Ok(token),
        }
    }

    /// Asks on a thread of its own: ending a helper can take longer than a cancel may.
    /// `refused` is the sign-in of the address, if the server has refused it.
    fn ask(
        &self,
        caller: &CallContext,
        bounded: &CallContext,
        scope: &Scope,
        address: &str,
        refused: Option<&Arc<Token>>,
    ) -> Result<Token, Failure> {
        let mut git = Program::new(&self.git.program);
        for (name, value) in &self.git.environment {
            git = git.env(name, value);
        }
        let (answers, caller) = (Arc::clone(&self.answers), caller.clone());
        let (user, address) = (scope.user.clone(), address.to_owned());
        let purpose = match scope.push {
            true => Purpose::Push,
            false => Purpose::Fetch,
        };
        let given = aside("gwz-http-helper", bounded, move || {
            answers.ask(&caller, git, &address, user.as_deref(), purpose)
        });
        match given? {
            Ok(answer) => {
                // The name in the address goes first.
                let user = scope.user.as_deref();
                let user = user.unwrap_or(answer.username.expose());
                let password = answer.password.expose();
                let kept = Some(Arc::clone(&answer));
                Ok(Token::new(user, password, IdentityKind::Helper, kept))
            }
            Err(error) => {
                let kind = match *error {
                    HelperError::TimedOut => FailureKind::TimedOut,
                    HelperError::Cancelled => FailureKind::Cancelled,
                    _ => FailureKind::SignInRefused,
                };
                let text = match (&*error, refused) {
                    (HelperError::Refused, _) => error.to_string(),
                    (_, Some(own)) => format!("{}, and {error}", own.refused()),
                    _ => format!("the server asks for a user name and password, but {error}"),
                };
                Err(Failure::new(kind, text))
            }
        }
    }
}

fn broke_down(error: impl std::error::Error + Send + Sync + 'static) -> Failure {
    let text = "gwz could not begin to sign in";
    Failure::new(FailureKind::Busy, text).with_source(error)
}

impl fmt::Debug for Git {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&OsString> = self.environment.iter().map(|(name, _)| name).collect();
        f.debug_struct("Git")
            .field("program", &self.program)
            .field("environment", &names)
            .finish()
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
