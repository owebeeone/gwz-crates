use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{Error as LibraryError, HashAlg, PublicKey};
use russh::{SendError, Signer};

use crate::Identity;

type Client = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

/// Where to look for the SSH agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentPlace {
    /// Where the user's surroundings say, given the value of `SSH_AUTH_SOCK`. On
    /// Windows a Pageant that runs comes before it, and without it the service of
    /// OpenSSH is asked. Only the first that is there counts, whatever it holds.
    Usual(Option<PathBuf>),
    /// At this socket or named pipe and nowhere else.
    Only(PathBuf),
}

/// One conversation with an SSH agent, which holds the private keys and signs
/// with them.
///
/// Its calls are futures of tokio, for a runtime with input and output, and wait
/// as long as the agent or the person it asks does. Dropping one ends the wait at
/// once, whatever the agent does. The conversation is then over, since a late
/// answer would be taken for that to the next question: drop the agent too.
pub struct Agent(Client);

impl Agent {
    /// Connects to the agent at `place`.
    pub async fn reach(place: &AgentPlace) -> Result<Self, AgentError> {
        match place {
            AgentPlace::Usual(named) => {
                let named = named.as_deref().filter(|name| !name.as_os_str().is_empty());
                usual(named).await.map(Self)
            }
            AgentPlace::Only(place) => Self::connect(place).await,
        }
    }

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

    /// The keys and certificates that it offers, in its order.
    pub async fn identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        let identities = self.0.request_identities().await?;
        let identities = identities.into_iter().map(|identity| match identity {
            AgentIdentity::PublicKey { key, .. } => key.into(),
            AgentIdentity::Certificate { certificate, .. } => certificate.into(),
        });
        Ok(identities.collect())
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
        use tokio::io::{copy, duplex, split};

        const NOT_REACHED: &str = "no SSH agent answers; start Pageant or the service OpenSSH \
                                   Authentication Agent, or check SSH_AUTH_SOCK";

        async fn usual(named: Option<&Path>) -> Result<Client, AgentError> {
            if pageant::wmmessage::is_pageant_running() {
                return pageant();
            }
            open(named.unwrap_or(Path::new(r"\\.\pipe\openssh-ssh-agent"))).await
        }

        async fn open(place: &Path) -> Result<Client, AgentError> {
            // A socket of Git Bash or Cygwin is a file here: it would open, and never answer.
            let place = place.to_string_lossy().replace('/', "\\");
            let pipe = r"\\.\pipe\";
            let name = place
                .get(..pipe.len())
                .filter(|start| start.eq_ignore_ascii_case(pipe))
                .map(|_| &place[pipe.len()..]);
            if name.is_none_or(|name| name.is_empty() || name.contains('\\')) {
                return Err(AgentError::NoPipe);
            }
            let agent = AgentClient::connect_named_pipe(&place).await;
            agent.map(AgentClient::dynamic).map_err(not_reached)
        }

        /// Pageant, on a thread of its own: an older one is asked with a window
        /// message, and the thread that sends it is held until there is an answer.
        /// That thread alone can stay behind if the conversation is dropped.
        fn pageant() -> Result<Client, AgentError> {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
            let runtime = runtime.map_err(AgentError::NotReached)?;
            let (ours, theirs) = duplex(1 << 14);
            let talk = async move {
                let Ok(line) = pageant::PageantStream::new().await else {
                    return;
                };
                let (mut answers, mut asks) = split(line);
                let (mut asked, mut answered) = split(theirs);
                // Over as soon as either side ends.
                tokio::select! {
                    _ = copy(&mut asked, &mut asks) => {}
                    _ = copy(&mut answers, &mut answered) => {}
                }
            };
            let thread = std::thread::Builder::new().name("gwz-pageant".into());
            let thread = thread.spawn(move || runtime.block_on(talk));
            thread.map_err(AgentError::NotReached)?;
            Ok(AgentClient::connect(ours).dynamic())
        }
    } else {
        const NOT_REACHED: &str = "no SSH agent answers; start one, or check SSH_AUTH_SOCK";

        async fn usual(named: Option<&Path>) -> Result<Client, AgentError> {
            open(named.ok_or(AgentError::NotSet)?).await
        }

        async fn open(place: &Path) -> Result<Client, AgentError> {
            let agent = AgentClient::connect_uds(place).await;
            agent.map(AgentClient::dynamic).map_err(not_reached)
        }
    }
}

/// Why an agent gave no keys or no signature. The text names no key.
#[derive(Debug)]
#[non_exhaustive]
pub enum AgentError {
    /// No place is set for the agent.
    NotSet,
    /// Nothing answers at the agent's place.
    NotReached(io::Error),
    /// On Windows, the place is not a named pipe.
    NoPipe,
    /// It ended the conversation or answered something else than was asked.
    BadAnswer,
    /// It answered that it does not sign: it is locked, has lost the key, or a
    /// person said no. Or a key file's key could not sign.
    NotSigned,
    /// The SSH session ended before the signature was asked for or used.
    SessionEnded,
}

impl AgentError {
    /// Whether it is clear that there is no signature with this key. Then the
    /// next key may be offered. Otherwise the sign-in stops, for nobody knows what
    /// the agent did or will still answer.
    pub fn is_refusal(&self) -> bool {
        matches!(self, Self::NotSigned)
    }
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
            Self::NotSet => "no SSH agent is set; start one and set SSH_AUTH_SOCK",
            Self::NotReached(_) => NOT_REACHED,
            Self::NoPipe => {
                "SSH_AUTH_SOCK does not name a Windows pipe; GWZ cannot use the agent of Git Bash \
                 or Cygwin. Unset it to use the agent of Windows, or set it to your agent's pipe"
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
