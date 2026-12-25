use std::error::Error;
use std::fmt;
use std::io;
use std::path::Path;

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{Error as LibraryError, HashAlg, PublicKey};
use russh::{SendError, Signer};

/// One conversation with an SSH agent, which holds the private keys and signs
/// with them.
///
/// Its calls are futures of tokio, for a runtime with input and output, and wait
/// as long as the agent or the person it asks does. Dropping one ends the wait at
/// once, whatever the agent does. The conversation is then over, since a late
/// answer would be taken for that to the next question: drop the agent too.
pub struct Agent(AgentClient<Box<dyn AgentStream + Send + Unpin>>);

impl Agent {
    /// Connects to the agent at `place`: a socket, or on Windows a named pipe.
    pub async fn connect(place: &Path) -> Result<Self, AgentError> {
        open(place).await.map(Self)
    }

    /// The public keys that it offers, in its order. Certificates are left out.
    pub async fn keys(&mut self) -> Result<Vec<PublicKey>, AgentError> {
        let identities = self.0.request_identities().await?;
        let plain = identities
            .into_iter()
            .filter_map(|identity| match identity {
                AgentIdentity::PublicKey { key, .. } => Some(key),
                AgentIdentity::Certificate { .. } => None,
            });
        Ok(plain.collect())
    }
}

/// Signs what the SSH library puts together for a sign-in: the session, the user
/// and the key. Nothing in it is the server's choice.
impl Signer for Agent {
    type Error = AgentError;

    async fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash: Option<HashAlg>,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        Ok(self.0.sign_request(key, hash, data).await?)
    }
}

impl fmt::Debug for Agent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent").finish_non_exhaustive()
    }
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        async fn open(
            place: &Path,
        ) -> Result<AgentClient<Box<dyn AgentStream + Send + Unpin>>, AgentError> {
            // A socket of Git Bash or Cygwin is a file here: it would open, and never answer.
            let name = place.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            if !name.starts_with(r"\\.\pipe\") {
                return Err(AgentError::NoPipe);
            }
            let agent = AgentClient::connect_named_pipe(place).await;
            agent.map(AgentClient::dynamic).map_err(not_reached)
        }
    } else {
        async fn open(
            place: &Path,
        ) -> Result<AgentClient<Box<dyn AgentStream + Send + Unpin>>, AgentError> {
            let agent = AgentClient::connect_uds(place).await;
            agent.map(AgentClient::dynamic).map_err(not_reached)
        }
    }
}

/// Why an agent gave no keys or no signature. The text names no key.
#[derive(Debug)]
#[non_exhaustive]
pub enum AgentError {
    /// Nothing answers at the agent's place.
    NotReached(io::Error),
    /// On Windows, the place is not a named pipe.
    NoPipe,
    /// It ended the conversation or answered something else than was asked.
    BadAnswer,
    /// It did not sign: it is locked, has lost the key, or a person said no.
    NotSigned,
    /// The SSH session ended before the signature was asked for or used.
    SessionEnded,
}

fn not_reached(error: LibraryError) -> AgentError {
    match error {
        LibraryError::IO(error) => AgentError::NotReached(error),
        error => error.into(),
    }
}

impl From<LibraryError> for AgentError {
    fn from(error: LibraryError) -> Self {
        match error {
            LibraryError::AgentFailure => Self::NotSigned,
            _ => Self::BadAnswer,
        }
    }
}

impl From<SendError> for AgentError {
    fn from(_: SendError) -> Self {
        Self::SessionEnded
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotReached(_) => "no SSH agent answers; start one, or check SSH_AUTH_SOCK",
            Self::NoPipe => {
                "SSH_AUTH_SOCK does not name a Windows pipe; GWZ cannot use the agent of Git Bash \
                 or Cygwin"
            }
            Self::BadAnswer => "the SSH agent gave no usable answer",
            Self::NotSigned => "the SSH agent did not sign with its key",
            Self::SessionEnded => "the SSH session ended during the sign-in",
        })
    }
}

impl Error for AgentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotReached(error) => Some(error),
            _ => None,
        }
    }
}
