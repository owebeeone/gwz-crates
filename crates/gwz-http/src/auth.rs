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

/// An `Authorization` header and whom it came from. It is wiped when dropped.
pub(crate) struct Token {
    header: Vec<u8>,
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
            parts,
            kind,
            answer,
        }
    }

    /// The user and password that an address holds.
    pub(crate) fn of_address(user: Option<&str>, password: &str) -> Self {
        let user = user.unwrap_or_default();
        Self::new(user, password, IdentityKind::Password, None)
    }

    /// The header to send, which no `Debug` of a request shows.
    pub(crate) fn header(&self) -> Option<HeaderValue> {
        let mut value = HeaderValue::from_bytes(&self.header).ok()?;
        value.set_sensitive(true);
        Some(value)
    }

    /// Whether a text of the server's repeats any of the sign-in.
    pub(crate) fn shown_in(&self, text: &[u8]) -> bool {
        let header = &self.header[b"Basic ".len()..];
        let parts = self.parts.iter().map(Vec::as_slice);
        parts.chain([header]).any(|part| holds(text, part))
    }

    fn refusal(&self) -> Failure {
        let text = match self.kind {
            IdentityKind::Password => {
                "the server refused the user name and password in the address".to_owned()
            }
            _ => HelperError::Refused.to_string(),
        };
        Failure::new(FailureKind::SignInRefused, text)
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

/// Base64 with padding, appended to `to`.
fn encode(bytes: &[u8], to: &mut Vec<u8>) {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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

/// Whether one of the server's `WWW-Authenticate` headers offers Basic.
pub(crate) fn offers_basic(headers: &HeaderMap) -> bool {
    let offered = headers.get_all(header::WWW_AUTHENTICATE).iter();
    // A realm is text for people, and need not be ASCII.
    let mut words = offered
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|part| part.trim_ascii().split(u8::is_ascii_whitespace).next());
    words.any(|word| word.eq_ignore_ascii_case(b"basic"))
}

/// What the server said to an answer: taken, or refused for good.
enum Kept {
    Accepted(Arc<Token>),
    Refused(Arc<Token>),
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

    /// What was accepted before, to be sent at once.
    pub(crate) fn remembered(&self, scope: &Scope) -> Option<Arc<Token>> {
        match self.kept().get(scope) {
            Some(Kept::Accepted(token)) => Some(Arc::clone(token)),
            _ => None,
        }
    }

    pub(crate) fn accepted(&self, scope: &Scope, token: &Arc<Token>) {
        let mut kept = self.kept();
        if !matches!(kept.get(scope), Some(Kept::Refused(_))) {
            kept.insert(scope.clone(), Kept::Accepted(Arc::clone(token)));
        }
    }

    /// The server refused `token`: it is not sent for `scope` again, and no helper is
    /// asked for it again. Gives the failure to tell.
    pub(crate) fn refused(&self, scope: &Scope, token: &Arc<Token>) -> Failure {
        if let Some(answer) = &token.answer {
            self.answers.refused(answer);
        }
        self.kept()
            .insert(scope.clone(), Kept::Refused(Arc::clone(token)));
        token.refusal()
    }

    /// What to send to a server that has refused a request without a sign-in: that of
    /// the address, else what the helpers answer for `address`.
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
        let token = match own {
            Some(token) => Arc::clone(token),
            None => Arc::new(self.ask(caller, bounded, scope, address)?),
        };
        match self.kept().get(scope) {
            Some(Kept::Refused(before)) if before.header == token.header => Err(token.refusal()),
            _ => Ok(token),
        }
    }

    /// Asks on a thread of its own: ending a helper can take longer than a cancel may.
    fn ask(
        &self,
        caller: &CallContext,
        bounded: &CallContext,
        scope: &Scope,
        address: &str,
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
        let (found, answer) = oneshot::channel();
        let named = thread::Builder::new().name("gwz-http-helper".into());
        let spawned = named.spawn(move || {
            let given = answers.ask(&caller, git, &address, user.as_deref(), purpose);
            let _ = found.send(given);
        });
        spawned.map_err(broke_down)?;
        let stall = Stall::new(None, LATE);
        match within(bounded, &stall, answer)?.map_err(broke_down)? {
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
                let text = match *error {
                    HelperError::Refused => error.to_string(),
                    _ => format!("the server asks for a user name and password, but {error}"),
                };
                Err(Failure::new(kind, text))
            }
        }
    }
}

fn broke_down(error: impl std::error::Error + Send + Sync + 'static) -> Failure {
    let text = "gwz could not ask a credential helper";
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
