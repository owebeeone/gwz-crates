use std::error::Error;
use std::fmt;
use std::sync::Arc;

use gwz_connect::IdentityKind;
use russh::Signer;
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::Signature;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, signature};

use crate::agent::Agent;
use crate::{AgentError, AgentPlace, KeyFile};

/// A public key, or a certificate for one, that a server may be offered. It
/// holds nothing secret. Its text is the kind and the fingerprint, as `ssh-add -l`
/// shows them, by which the user can tell which key it was.
#[derive(Clone)]
pub struct Identity {
    offer: AgentIdentity,
    public: String,
}

impl Identity {
    /// What the SSH library offers: a plain key with
    /// `authenticate_publickey_with`, a certificate with
    /// `authenticate_certificate_with`.
    pub fn offer(&self) -> &AgentIdentity {
        &self.offer
    }

    /// The whole key or certificate as text. Two are equal only if a server
    /// cannot tell them apart, so a connection may be kept under it.
    pub fn public(&self) -> &str {
        &self.public
    }
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public
    }
}

impl Eq for Identity {}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = self.public.split(' ').next().unwrap_or_default();
        // An agent can name a kind as it likes, and this goes to a terminal.
        let plain = !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_graphic());
        let kind = if plain { kind } else { "unknown-kind" };
        let fingerprint = self.offer.public_key().fingerprint(HashAlg::Sha256);
        write!(f, "{kind} {fingerprint}")
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({self})")
    }
}

/// The kind and the key of a line, without the comment.
fn without_comment(line: Result<String, russh::keys::ssh_key::Error>) -> String {
    let line = line.unwrap_or_default();
    line.split(' ').take(2).collect::<Vec<_>>().join(" ")
}

impl From<PublicKey> for Identity {
    fn from(key: PublicKey) -> Self {
        Self {
            public: without_comment(key.to_openssh()),
            offer: key.into(),
        }
    }
}

impl From<Certificate> for Identity {
    fn from(certificate: Certificate) -> Self {
        Self {
            public: without_comment(certificate.to_openssh()),
            offer: certificate.into(),
        }
    }
}

/// What a text that [`Identities::prove`] has signed is for.
const PURPOSE: &[u8] = b"gwz-connection-reuse";

/// The identities to offer in one sign-in, and what signs with them.
///
/// Offer them in their order until the server accepts one. If signing fails, only
/// a [clear refusal](AgentError::is_refusal) lets the next one be offered.
///
/// Its calls are futures of tokio, for a runtime with input and output, and wait as
/// long as the agent or the person it asks does. Dropping one ends the wait at once,
/// whatever the agent does, and ends this as well: drop it too.
#[derive(Debug)]
pub struct Identities {
    offers: Vec<Identity>,
    unusable: usize,
    signer: Holder,
}

enum Holder {
    Agent(Agent),
    File(Arc<PrivateKey>),
}

impl Identities {
    /// Without `chosen`, every key of the agent in the agent's order.
    ///
    /// With it, that one key and never another. A private key signs by itself,
    /// and no agent is asked. A public key must be in the agent, which signs.
    pub async fn find(
        chosen: Option<&KeyFile>,
        place: &AgentPlace,
    ) -> Result<Self, IdentitiesError> {
        let chosen = match chosen {
            Some(KeyFile {
                identity,
                private: Some(key),
            }) => {
                return Ok(Self {
                    offers: vec![identity.clone()],
                    unusable: 0,
                    signer: Holder::File(Arc::clone(key)),
                });
            }
            Some(file) => Some(&file.identity),
            None => None,
        };
        let (agent, held) = Agent::reach(place).await?;
        let mut offers = held.identities;
        if let Some(chosen) = chosen {
            offers.retain(|offer| offer == chosen);
            offers.truncate(1);
            if offers.is_empty() {
                return Err(IdentitiesError::NotInAgent);
            }
        }
        if offers.is_empty() {
            return Err(match held.unusable {
                0 => IdentitiesError::NoKeys,
                _ => IdentitiesError::NoUsableKeys,
            });
        }
        Ok(Self {
            offers,
            unusable: held.unusable,
            signer: Holder::Agent(agent),
        })
    }

    /// The identities, in the order in which to offer them: at least one.
    pub fn offers(&self) -> &[Identity] {
        &self.offers
    }

    /// How many keys of the agent are not among them, since they are of a kind or in a
    /// form that GWZ cannot use.
    pub fn unusable(&self) -> usize {
        self.unusable
    }

    /// Shows that `identity`, one of the [offers](Self::offers), can still sign, with a new
    /// random text. That has the form of what `ssh-keygen -Y sign` signs, so that nobody can
    /// take it for a sign-in.
    pub async fn prove(&mut self, identity: &Identity) -> Result<(), AgentError> {
        let mut random = [0; 64];
        aws_lc_rs::rand::fill(&mut random).map_err(|_| AgentError::NotSigned)?;
        let mut text = b"SSHSIG".to_vec();
        for field in [PURPOSE, b"", b"sha512", &random] {
            text.extend((field.len() as u32).to_be_bytes());
            text.extend(field);
        }
        let public = identity.offer.public_key().into_owned();
        let is_rsa = matches!(public.algorithm(), Algorithm::Rsa { .. });
        let hash = is_rsa.then_some(HashAlg::Sha512);
        let signed = self.auth_sign(&identity.offer, hash, text.clone());
        let signed = signed.await?;
        let signature = signed
            .strip_prefix(&text[..])
            .and_then(|rest| rest.get(4..));
        let signature = signature.and_then(|signature| Signature::try_from(signature).ok());
        let verified = signature.map(|one| signature::Verifier::verify(&public, &text, &one));
        match verified {
            Some(Ok(())) => Ok(()),
            _ => Err(AgentError::NotSigned),
        }
    }

    /// Whether a key file or the agent signs.
    pub fn kind(&self) -> IdentityKind {
        match self.signer {
            Holder::Agent(_) => IdentityKind::Agent,
            Holder::File(_) => IdentityKind::KeyFile,
        }
    }
}

impl Signer for Identities {
    type Error = AgentError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash: Option<HashAlg>,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        match &mut self.signer {
            Holder::Agent(agent) => agent.auth_sign(key, hash, data).await,
            Holder::File(key) => sign(key, hash, data).map_err(|_| AgentError::NotSigned),
        }
    }
}

/// `data` with its signature behind it, as the library sends them.
fn sign(
    key: &PrivateKey,
    hash: Option<HashAlg>,
    mut data: Vec<u8>,
) -> Result<Vec<u8>, signature::Error> {
    let signed: Signature = match key.key_data() {
        KeypairData::Rsa(key) => signature::Signer::try_sign(&(key, hash), &data)?,
        key => signature::Signer::try_sign(key, &data)?,
    };
    let signed = Vec::<u8>::try_from(signed).map_err(|_| signature::Error::new())?;
    data.extend((signed.len() as u32).to_be_bytes());
    data.extend(signed);
    Ok(data)
}

impl fmt::Debug for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Agent(_) => "Agent",
            Self::File(_) => "File",
        })
    }
}

/// Why there is nothing to sign in with. The text names no key.
#[derive(Debug)]
#[non_exhaustive]
pub enum IdentitiesError {
    /// The agent could not be asked.
    Agent(AgentError),
    /// The agent holds no key.
    NoKeys,
    /// The agent holds only keys that GWZ cannot use.
    NoUsableKeys,
    /// The agent does not hold the key that was chosen.
    NotInAgent,
}

impl From<AgentError> for IdentitiesError {
    fn from(error: AgentError) -> Self {
        Self::Agent(error)
    }
}

impl fmt::Display for IdentitiesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent(error) => error.fmt(f),
            Self::NoKeys => f.write_str("the SSH agent holds no key; add one with ssh-add"),
            Self::NoUsableKeys => f.write_str(
                "the SSH agent holds only keys that GWZ cannot use; add an Ed25519, ECDSA or \
                 RSA key with ssh-add",
            ),
            Self::NotInAgent => f.write_str(
                "the SSH agent does not hold the chosen key; add it with ssh-add. No other key \
                 was tried",
            ),
        }
    }
}

impl Error for IdentitiesError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Agent(error) => error.source(),
            _ => None,
        }
    }
}
