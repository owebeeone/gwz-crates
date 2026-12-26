//! Signing in with the user's Windows session. That signs a connection in and not a
//! request, so all steps of it go over one connection, which then serves nobody who signs
//! in otherwise.

use bytes::Bytes;
use gwz_connect::{CallContext, Failure, FailureKind};
use gwz_winauth::{Package, SESSIONS, Session};
use hyper::Response;
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderValue};

use crate::auth::{aside, decode, encode, offers};
use crate::der::end_point;
use crate::exchange::{REST, Started, cut_off};
use crate::upload::NOTHING;

/// The most steps of one sign-in. NTLM takes two, and Kerberos one.
const STEPS: usize = 8;

/// A sign-in that is under way: Windows' own, or a test's.
pub(crate) trait Steps: Send {
    fn step(&mut self, binding: Option<&[u8]>, received: Option<&[u8]>) -> Result<Vec<u8>, u32>;
}

impl Steps for Session {
    fn step(&mut self, binding: Option<&[u8]>, received: Option<&[u8]>) -> Result<Vec<u8>, u32> {
        Session::step(self, binding, received)
    }
}

/// Begins a sign-in at a host.
pub(crate) type Begin = fn(Package, &str) -> Result<Box<dyn Steps>, u32>;

/// How this system signs in with the user's session, if it can.
pub(crate) fn system() -> Option<Begin> {
    let begin: Begin = |package, host| Ok(Box::new(Session::new(package, host)?));
    SESSIONS.then_some(begin)
}

/// How far a connection is signed in with the user's session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Signed {
    #[default]
    No,
    /// Between two steps, where no other request may go over it.
    Begun,
    Connection,
    /// One token was enough. Such a server, as Kerberos has them, may want a new one with
    /// each request.
    EachRequest,
}

/// The way that a server which refuses a request offers for a session.
pub(crate) fn offered(headers: &HeaderMap) -> Option<Package> {
    let mut both = [Package::Negotiate, Package::Ntlm].into_iter();
    both.find(|package| offers(headers, package.name()).next().is_some())
}

/// What the server answers to a step, if the sign-in goes on.
fn received(response: &Response<Incoming>, package: Package) -> Option<Vec<u8>> {
    let refused = response.status() == 401;
    let mut answers = offers(response.headers(), package.name()).filter(|_| refused);
    answers.find_map(|answer| decode(answer).filter(|answer| !answer.is_empty()))
}

impl Started {
    /// One step, on a thread of its own, for Windows may ask a domain controller. Gives
    /// the header that carries it.
    fn step(
        &self,
        context: &CallContext,
        package: Package,
        steps: Option<Box<dyn Steps>>,
        received: Option<Vec<u8>>,
    ) -> Result<(Box<dyn Steps>, HeaderValue), Failure> {
        let begin = self.memory.sessions.ok_or_else(cut_off)?;
        let conn = self.lease.as_deref().ok_or_else(cut_off)?;
        let binding = conn.certificate.as_deref().and_then(end_point);
        let host = self.target.key.host.clone();
        let done = aside("gwz-http-session", context, move || {
            let mut steps = match steps {
                Some(steps) => steps,
                None => begin(package, &host)?,
            };
            let token = steps.step(binding.as_deref(), received.as_deref())?;
            Ok((steps, token))
        })?;
        let (steps, token) = done.map_err(|code: u32| {
            let text =
                format!("Windows could not sign in to the server with your session (0x{code:08x})");
            Failure::new(FailureKind::SignInRefused, text)
        })?;
        let mut header = format!("{} ", package.name()).into_bytes();
        encode(&token, &mut header);
        let mut header = HeaderValue::from_bytes(&header).expect("base64 is a header value");
        header.set_sensitive(true);
        Ok((steps, header))
    }

    /// What a request shows besides, on a connection that is signed in.
    pub(crate) fn token_for_each(
        &self,
        context: &CallContext,
        package: Package,
    ) -> Result<Option<HeaderValue>, Failure> {
        let signed = self.lease.as_deref().map(|conn| conn.signed);
        if signed != Some(Signed::EachRequest) {
            return Ok(None);
        }
        let (_, header) = self.step(context, package, None, None)?;
        Ok(Some(header))
    }

    /// Signs the borrowed connection in, with requests that may be sent any number of
    /// times: the list itself, or before a transfer a request of nothing. Gives the
    /// answer that is one to the list, or that is a no.
    pub(crate) fn join(
        &mut self,
        context: &CallContext,
        package: Package,
    ) -> Result<Option<Response<Incoming>>, Failure> {
        let nothing = (!self.lists()).then(|| Bytes::from_static(NOTHING));
        let (mut steps, mut answer) = (None, None);
        for step in 0..STEPS {
            let (next, header) = self.step(context, package, steps, answer)?;
            steps = Some(next);
            self.sign(Signed::Begun);
            let sent = self.send(context, nothing.as_ref(), Some(header));
            let response = sent.map_err(|lost| lost.failure)?;
            answer = received(&response, package);
            let refused = response.status() == 401;
            if answer.is_none() && !refused {
                self.sign(match step {
                    0 => Signed::EachRequest,
                    _ => Signed::Connection,
                });
            }
            if answer.is_none() && (nothing.is_none() || response.status() != 200) {
                return Ok(Some(response));
            }
            // The rest of the sign-in, and the request itself, go over the same one.
            let rest = self.collect(context, &mut response.into_body(), REST)?;
            let conn = self.lease.as_deref_mut().ok_or_else(cut_off)?;
            if rest.is_none() || !conn.usable(context)? {
                return Err(cut_off());
            }
            if answer.is_none() {
                return Ok(None);
            }
        }
        let text = "the server does not end the sign-in with your Windows session";
        Err(Failure::new(FailureKind::Protocol, text))
    }

    fn sign(&mut self, signed: Signed) {
        if let Some(conn) = self.lease.as_deref_mut() {
            conn.signed = signed;
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
