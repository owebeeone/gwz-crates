//! Signing in: with the password of the address, then with one key after the other, and
//! with the answer of a credential helper to a server that takes no key.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use base64ct::{Base64, Encoding};
use gwz_connect::{CallContext, Failure, FailureKind, IdentityKind, Stall};
use gwz_credentials::{AgentError, HelperError, Identities, Identity, KeyFile, fill, is_certain};
use gwz_pool::Key;
use gwz_process::Program;
use russh::client::{self, AuthResult};
use russh::keys::HashAlg;
use russh::keys::agent::AgentIdentity;
use russh::{MethodKind, MethodSet, Signer};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::time::sleep;

use super::{End, Server, Session, cause};
use crate::known_hosts::KnownHosts;
use crate::{Limits, PORT, Settings};

const SERVER_LATE: &str =
    "the server did not answer the sign-in in time; try again, or allow a longer SSH timeout";
const AGENT_LATE: &str =
    "the SSH agent did not answer in time; it may be waiting for you to allow the use of a key";

/// How often to look whether the server has hung up while the agent is asked and
/// something of the server's is unread.
const LOOK: Duration = Duration::from_millis(100);

/// What to sign in with.
pub(crate) struct Proof {
    /// It comes first, as for 1.0.22.
    pub(crate) password: Option<String>,
    /// The only key to offer. Without it, those of the agent.
    pub(crate) chosen: Option<KeyFile>,
}

impl Proof {
    /// What a connection is kept under: the same for the same proof only. A password is
    /// hidden in it, so that it says nothing without `salt`.
    pub(crate) fn name<'a>(&self, salt: impl FnOnce() -> &'a [u8; 32]) -> String {
        let key = match &self.chosen {
            Some(file) => file.identity().public(),
            None => "agent",
        };
        let Some(password) = &self.password else {
            return key.to_owned();
        };
        let mut hidden = Context::new(&SHA256);
        hidden.update(salt());
        hidden.update(password.as_bytes());
        let hidden = Base64::encode_string(hidden.finish().as_ref());
        format!("password {hidden}, {key}")
    }
}

/// What the server and the agent did not take.
#[derive(Default)]
struct Tried {
    password: bool,
    refused: Vec<String>,
    unsigned: Vec<String>,
    /// Accepted, but not as enough.
    half: Option<String>,
    /// How many keys the agent holds that cannot be offered.
    unusable: usize,
    /// The key was chosen.
    only: bool,
}

/// How far the password of the address and the keys have led.
enum Reached {
    /// Signed in, with this key if it was one.
    In(Option<Box<Taken>>),
    /// The server takes a password, and no key.
    Password(Tried),
}

/// The key that a server took, and those that it had refused before, if that one key was
/// enough for it.
type Taken = (Identity, Option<Vec<Identity>>);

/// What an operation has found out about a key, so that it signs only once.
pub(crate) struct Proved {
    /// The name under which the pool keeps the connections that it may have signed in.
    place: String,
    key: Identity,
    proof: Again,
}

/// Whether a key signs again.
#[derive(Clone)]
enum Again {
    /// It does, and these would be offered before it now.
    Signed(Vec<Identity>),
    Not,
    /// Nothing came in time.
    Late,
}

/// Whether a server that goes on with `methods` takes a password and no key.
fn only_passwords(methods: &MethodSet) -> bool {
    methods.contains(&MethodKind::Password) && !methods.contains(&MethodKind::PublicKey)
}

impl Tried {
    /// The refusal, with what else there is to say.
    fn refusal(self, more: Option<String>) -> Failure {
        let mut said = Vec::new();
        if self.password {
            said.push("the server refused the password in the address".to_owned());
        }
        if !self.refused.is_empty() {
            let keys = self.refused.join(", ");
            said.push(match self.only {
                true => format!("the server refused the chosen key {keys}, and no other was tried"),
                false => format!("the server refused what the SSH agent holds: {keys}"),
            });
        }
        if !self.unsigned.is_empty() {
            let keys = self.unsigned.join(", ");
            said.push(format!("nothing was signed with {keys}"));
        }
        if let Some(key) = self.half {
            said.push(format!("the server wants more than the key {key}"));
        }
        if self.unusable > 0 {
            let number = self.unusable;
            said.push(format!(
                "{number} more in the SSH agent cannot be used by GWZ"
            ));
        }
        said.extend(more);
        if said.is_empty() {
            said.push("the server ended the sign-in".to_owned());
        }
        Failure::new(FailureKind::SignInRefused, said.join("; "))
    }

    /// The server has ended the connection.
    fn ended(self, end: End) -> Failure {
        match end.refuses() {
            true => self.refusal(None),
            false => end.failure(),
        }
    }
}

impl End {
    /// The server left while the agent was asked.
    fn deserted(self) -> Failure {
        let failure = self.failure();
        match failure.kind() {
            FailureKind::ConnectionLost => {
                let text = "the server ended the connection while the SSH agent was asked to sign";
                Failure::new(FailureKind::ConnectionLost, text).with_source(failure)
            }
            _ => failure,
        }
    }
}

/// Signs, while the time is the agent's and not the server's.
struct Watched<'a> {
    identities: Identities,
    socket: TcpStream,
    stall: &'a Stall,
    limits: Limits,
    /// The server hung up meanwhile.
    deserted: bool,
    /// How to sign with RSA here, once the server was asked.
    rsa: Option<Option<HashAlg>>,
}

impl Signer for Watched<'_> {
    type Error = AgentError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash: Option<HashAlg>,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        self.stall.turn(Some(self.limits.agent), AGENT_LATE);
        let signed = tokio::select! {
            biased;
            signed = self.identities.auth_sign(key, hash, data) => signed,
            () = hung_up(&self.socket) => {
                self.deserted = true;
                Err(AgentError::SessionEnded)
            }
        };
        self.stall.turn(self.limits.sign_in(), SERVER_LATE);
        signed
    }
}

/// Waits until the server has ended the connection. The library does not notice while it
/// waits for a signature.
async fn hung_up(socket: &TcpStream) {
    while let Ok(ready) = socket.ready(Interest::READABLE).await {
        if ready.is_read_closed() {
            return;
        }
        sleep(LOOK).await;
    }
}

impl Limits {
    /// How long the server has for one answer in the sign-in. Its look at who signs in
    /// can take GitHub 9 s, which is the usual limit for a silence, so this is twice that.
    fn sign_in(&self) -> Option<Duration> {
        self.silence.map(|silence| silence.saturating_mul(2))
    }
}

impl Session {
    /// Signs in to the server `to` with `proof`, whose key may be in the agent, or with
    /// the answer of a credential helper. `socket` is what
    /// [`connect`](super::connect) gave. What was offered last is noted in any case.
    pub(crate) fn sign_in(
        &mut self,
        context: &CallContext,
        socket: TcpStream,
        to: &Key,
        proof: &Proof,
        settings: &Settings,
    ) -> Result<(), Failure> {
        let user = to.user.as_deref().unwrap_or_default();
        match self.with_proof(context, socket, user, proof, settings)? {
            Reached::In(None) => {}
            Reached::In(Some(taken)) => {
                let (key, refused) = *taken;
                (self.key, self.refused) = (Some(key), refused);
            }
            Reached::Password(tried) => {
                self.with_helper(context, tried, user, to, settings)?;
            }
        }
        Ok(())
    }

    /// Whether a later operation may use the connection: `known_hosts` still lists the
    /// server, and the key that the server took signs again, for a user may have taken
    /// either away meanwhile. A new key that would be offered before it might sign in as
    /// somebody else, and so ends this too. One without a key, or with more than one, is
    /// never good for a second operation. `proved` has what this operation has found out.
    pub(crate) fn holds_good(
        &mut self,
        context: &CallContext,
        to: &Key,
        proof: &Proof,
        settings: &Settings,
        proved: &Mutex<Vec<Proved>>,
    ) -> Result<bool, Failure> {
        let known = KnownHosts::of(settings, to);
        let (Some(key), Some(refused)) = (&self.key, &self.refused) else {
            return Ok(false);
        };
        if !known.is_ok_and(|known| self.is_known(&known)) {
            return Ok(false);
        }
        // While one connection's key signs, the others wait: a person may have to touch it.
        let mut proved = proved.lock().unwrap_or_else(PoisonError::into_inner);
        let mut before = proved.iter();
        let before = before.find(|one| one.place == to.identity && one.key == *key);
        let proof = match before {
            Some(before) => before.proof.clone(),
            None => {
                let signed = self.signs_again(context, key, refused, proof, settings)?;
                let Some(proof) = signed else {
                    return Ok(false);
                };
                proved.push(Proved {
                    place: to.identity.clone(),
                    key: key.clone(),
                    proof: proof.clone(),
                });
                proof
            }
        };
        match proof {
            // What one server has refused says nothing about another.
            Again::Signed(before) => Ok(before.iter().all(|one| refused.contains(one))),
            Again::Not => Ok(false),
            Again::Late => Err(Failure::new(FailureKind::TimedOut, AGENT_LATE)),
        }
    }

    /// Has `key` sign. `None` if another would be offered before it now that is not among
    /// those `refused`: then nothing signs, and nothing is known about the key.
    fn signs_again(
        &self,
        context: &CallContext,
        key: &Identity,
        refused: &[Identity],
        proof: &Proof,
        settings: &Settings,
    ) -> Result<Option<Again>, Failure> {
        let stall = Stall::new(Some(self.limits.agent), AGENT_LATE);
        let signed = self.engine.run(context, &stall, async {
            let found = Identities::find(proof.chosen.as_ref(), &settings.agent).await;
            let Ok(mut found) = found else {
                return Some(Again::Not);
            };
            let Some(place) = found.offers().iter().position(|one| one == key) else {
                return Some(Again::Not);
            };
            let before = found.offers()[..place].to_vec();
            if !before.iter().all(|one| refused.contains(one)) {
                return None;
            }
            Some(match found.prove(key).await {
                Ok(()) => Again::Signed(before),
                Err(_) => Again::Not,
            })
        });
        match signed {
            Err(failure) if failure.kind() == FailureKind::TimedOut && context.check().is_ok() => {
                Ok(Some(Again::Late))
            }
            signed => signed,
        }
    }

    fn with_proof(
        &mut self,
        context: &CallContext,
        socket: TcpStream,
        user: &str,
        proof: &Proof,
        settings: &Settings,
    ) -> Result<Reached, Failure> {
        let (handle, offered) = (&mut self.handle, &mut self.spent.identity);
        let limits = self.limits;
        let stall = Stall::new(limits.sign_in(), SERVER_LATE);
        self.engine.run(context, &stall, async {
            let mut tried = Tried {
                only: proof.chosen.is_some(),
                ..Tried::default()
            };
            // One that was chosen never gives way to a helper.
            let asks_helper =
                |methods: &MethodSet| proof.chosen.is_none() && only_passwords(methods);
            if let Some(password) = &proof.password {
                match with_password(handle, user, password, &stall, offered).await {
                    Ok(None) => return Ok(Reached::In(None)),
                    Ok(Some(methods)) => {
                        tried.password = offered.is_some();
                        if asks_helper(&methods) {
                            return Ok(Reached::Password(tried));
                        }
                    }
                    Err(end) => {
                        tried.password = offered.is_some();
                        return Err(tried.ended(end));
                    }
                }
            }
            stall.turn(Some(limits.agent), AGENT_LATE);
            let found = Identities::find(proof.chosen.as_ref(), &settings.agent).await;
            let identities = match found {
                Ok(identities) => identities,
                Err(error) => {
                    // Perhaps the server wants none. It was not asked yet.
                    if proof.password.is_none() && proof.chosen.is_none() {
                        stall.turn(limits.sign_in(), SERVER_LATE);
                        match handle.authenticate_none(user).await {
                            Ok(AuthResult::Success) => return Ok(Reached::In(None)),
                            Ok(AuthResult::Failure {
                                remaining_methods, ..
                            }) if asks_helper(&remaining_methods) => {
                                return Ok(Reached::Password(tried));
                            }
                            _ => {}
                        }
                    }
                    return Err(tried.refusal(Some(error.to_string())).with_source(error));
                }
            };
            *offered = Some(identities.kind());
            tried.unusable = identities.unusable();
            let offers = identities.offers().to_vec();
            let mut signer = Watched {
                identities,
                socket,
                stall: &stall,
                limits,
                deserted: false,
                rsa: None,
            };
            for (number, offer) in offers.iter().enumerate() {
                stall.turn(limits.sign_in(), SERVER_LATE);
                let name = offer.to_string();
                let answer = with_key(handle, user, offer.offer(), &mut signer).await;
                match answer {
                    Ok(AuthResult::Success) => {
                        let refused = tried.half.is_none().then(|| offers[..number].to_vec());
                        return Ok(Reached::In(Some(Box::new((offer.clone(), refused)))));
                    }
                    Ok(AuthResult::Failure {
                        partial_success: true,
                        ..
                    }) => tried.half = Some(name),
                    // The library says this also when the connection ended.
                    Ok(AuthResult::Failure {
                        remaining_methods, ..
                    }) if remaining_methods.is_empty() => {
                        tried.refused.push(name);
                        return Err(tried.ended(cause(handle).await));
                    }
                    Ok(AuthResult::Failure {
                        remaining_methods, ..
                    }) => {
                        tried.refused.push(name);
                        if tried.half.is_none() && asks_helper(&remaining_methods) {
                            return Ok(Reached::Password(tried));
                        }
                    }
                    Err(AgentError::SessionEnded) if signer.deserted => {
                        let end = cause(handle).await;
                        if !end.refuses() {
                            return Err(end.deserted());
                        }
                        let text = format!("the server left while {name} was to sign");
                        return Err(tried.refusal(Some(text)));
                    }
                    Err(AgentError::SessionEnded) => {
                        return Err(tried.ended(cause(handle).await));
                    }
                    Err(error) if error.is_refusal() => tried.unsigned.push(name),
                    // Nobody knows what the agent did.
                    Err(error) => {
                        return Err(tried.refusal(Some(error.to_string())).with_source(error));
                    }
                }
            }
            Err(tried.refusal(None))
        })?
    }

    /// Asks Git's credential helpers for the password of `user`, once, and offers it.
    /// The runtime of the connection goes on meanwhile.
    fn with_helper(
        &mut self,
        context: &CallContext,
        tried: Tried,
        user: &str,
        to: &Key,
        settings: &Settings,
    ) -> Result<(), Failure> {
        let only = "the server takes only passwords";
        let Some(git) = &settings.git else {
            return Err(tried.refusal(Some(only.to_owned())));
        };
        let Some(address) = asking(to) else {
            let text = "the host cannot be told for certain from the address, so no Git \
                        credential helper is asked";
            return Err(tried.refusal(Some(format!("{only}, and {text}"))));
        };
        let call = context.with_deadline(Instant::now() + self.limits.helper);
        let answer = fill(&call, Program::new(git), &address, Some(user));
        context.check()?;
        let answer = answer.map_err(|error| {
            let text = format!("{only}, and {error}");
            match error {
                HelperError::TimedOut => Failure::new(FailureKind::TimedOut, text),
                error => tried.refusal(Some(text)).with_source(error),
            }
        })?;
        let (handle, offered) = (&mut self.handle, &mut self.spent.identity);
        // Whatever user name it answers, the one of the address signs in.
        *offered = Some(IdentityKind::Helper);
        let stall = Stall::new(self.limits.sign_in(), SERVER_LATE);
        self.engine.run(context, &stall, async {
            let password = answer.password.expose();
            match handle.authenticate_password(user, password).await {
                Ok(AuthResult::Success) => Ok(()),
                Ok(AuthResult::Failure {
                    remaining_methods, ..
                }) if !remaining_methods.is_empty() => {
                    let text = "the server refused the password from the Git credential helper";
                    Err(Tried::default().refusal(Some(text.to_owned())))
                }
                _ => Err(Tried::default().ended(cause(handle).await)),
            }
        })?
    }
}

/// What to ask a credential helper about for the server `to`. Nothing if a helper could
/// read the host as another one: its answer would go to the wrong server.
fn asking(to: &Key) -> Option<String> {
    let host = match to.host.contains(':') {
        true => format!("[{}]", to.host),
        false => to.host.clone(),
    };
    is_certain(&to.host).then(|| match to.port {
        PORT => format!("ssh://{host}"),
        port => format!("ssh://{host}:{port}"),
    })
}

/// Offers the password if the server takes any. Gives what else the server takes, if
/// that was not enough.
async fn with_password(
    handle: &mut client::Handle<Server>,
    user: &str,
    password: &str,
    stall: &Stall,
    offered: &mut Option<IdentityKind>,
) -> Result<Option<MethodSet>, End> {
    // A server that wants none is not to learn it.
    let mut answer = handle.authenticate_none(user).await;
    if let Ok(AuthResult::Failure {
        remaining_methods, ..
    }) = &answer
        && remaining_methods.contains(&MethodKind::Password)
    {
        stall.moved();
        *offered = Some(IdentityKind::Password);
        answer = handle.authenticate_password(user, password).await;
    }
    match answer {
        Ok(AuthResult::Success) => Ok(None),
        Ok(AuthResult::Failure {
            remaining_methods, ..
        }) if !remaining_methods.is_empty() => Ok(Some(remaining_methods)),
        _ => Err(cause(handle).await),
    }
}

async fn with_key(
    handle: &mut client::Handle<Server>,
    user: &str,
    offer: &AgentIdentity,
    signer: &mut Watched<'_>,
) -> Result<AuthResult, AgentError> {
    let mut hash = None;
    if offer.public_key().algorithm().is_rsa() {
        if signer.rsa.is_none() {
            let best = handle.best_supported_rsa_hash().await;
            signer.rsa = Some(best.map_err(|_| AgentError::SessionEnded)?.flatten());
        }
        hash = signer.rsa.flatten();
    }
    match offer.clone() {
        AgentIdentity::PublicKey { key, .. } => {
            let answer = handle.authenticate_publickey_with(user, key, hash, signer);
            answer.await
        }
        AgentIdentity::Certificate { certificate, .. } => {
            let answer = handle.authenticate_certificate_with(user, certificate, hash, signer);
            answer.await
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
