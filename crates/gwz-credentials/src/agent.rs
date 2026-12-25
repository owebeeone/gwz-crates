use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::key::parse_public_key;
use russh::keys::{Error as LibraryError, HashAlg};
use russh::{SendError, Signer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::Identity;

type Line = Box<dyn AgentStream + Send + Unpin>;

/// Asks for the keys, with the length of the question before it.
const LIST: [u8; 5] = [0, 0, 0, 1, 11];
/// The first byte of the answer.
const KEYS: u8 = 12;
const FAILURE: u8 = 5;
/// The longest answer to read, as for the SSH library and the agent of OpenSSH.
const LONGEST: usize = 256 * 1024;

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
pub(crate) struct Agent(AgentClient<Line>);

/// What an agent holds.
pub(crate) struct Held {
    /// The keys and certificates, in its order.
    pub(crate) identities: Vec<Identity>,
    /// How many more there are, which the SSH library cannot use.
    pub(crate) unusable: usize,
}

impl Agent {
    /// Connects to the agent at `place` and asks what it holds.
    pub(crate) async fn reach(place: &AgentPlace) -> Result<(Self, Held), AgentError> {
        let mut line = match place {
            AgentPlace::Usual(named) => {
                let named = named.as_deref().filter(|name| !name.as_os_str().is_empty());
                usual(named).await?
            }
            AgentPlace::Only(place) => open(place).await?,
        };
        let held = list(&mut line).await?;
        Ok((Self(AgentClient::connect(line)), held))
    }
}

/// Not with the library, for which one key that it cannot read, or whose comment is
/// not UTF-8, spoils the whole answer.
async fn list(line: &mut Line) -> Result<Held, AgentError> {
    let broken = |_| AgentError::BadAnswer;
    line.write_all(&LIST).await.map_err(broken)?;
    line.flush().await.map_err(broken)?;
    let length = line.read_u32().await.map_err(broken)? as usize;
    if length > LONGEST {
        return Err(AgentError::BadAnswer);
    }
    let mut answer = vec![0; length];
    line.read_exact(&mut answer).await.map_err(broken)?;
    let mut held = Held {
        identities: Vec::new(),
        unusable: 0,
    };
    let mut rest = match answer.split_first() {
        Some((&KEYS, rest)) => rest,
        // It lists nothing, as when it is locked.
        Some((&FAILURE, _)) => return Ok(held),
        _ => return Err(AgentError::BadAnswer),
    };
    for _ in 0..number(&mut rest)? {
        let key = parse_public_key(field(&mut rest)?);
        let _comment = field(&mut rest)?;
        match key {
            Ok(key) => held.identities.push(match key.key_data().certificate() {
                Some(certificate) => certificate.clone().into(),
                None => key.into(),
            }),
            Err(_) => held.unusable += 1,
        }
    }
    Ok(held)
}

/// Takes a number from the start of `rest`.
fn number(rest: &mut &[u8]) -> Result<u32, AgentError> {
    let (number, after) = rest.split_first_chunk().ok_or(AgentError::BadAnswer)?;
    *rest = after;
    Ok(u32::from_be_bytes(*number))
}

/// Takes a length and as many bytes from the start of `rest`.
fn field<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], AgentError> {
    let length = number(rest)? as usize;
    let (field, after) = rest.split_at_checked(length).ok_or(AgentError::BadAnswer)?;
    *rest = after;
    Ok(field)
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

        async fn usual(named: Option<&Path>) -> Result<Line, AgentError> {
            if pageant::wmmessage::is_pageant_running() {
                return pageant();
            }
            open(named.unwrap_or(Path::new(r"\\.\pipe\openssh-ssh-agent"))).await
        }

        async fn open(place: &Path) -> Result<Line, AgentError> {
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
            agent.map(AgentClient::into_inner).map_err(not_reached)
        }

        /// Pageant, on a thread of its own: an older one is asked with a window
        /// message, and the thread that sends it is held until there is an answer.
        /// That thread alone can stay behind if the conversation is dropped.
        fn pageant() -> Result<Line, AgentError> {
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
            Ok(Box::new(ours))
        }
    } else {
        const NOT_REACHED: &str = "no SSH agent answers; start one, or check SSH_AUTH_SOCK";

        async fn usual(named: Option<&Path>) -> Result<Line, AgentError> {
            open(named.ok_or(AgentError::NotSet)?).await
        }

        async fn open(place: &Path) -> Result<Line, AgentError> {
            let agent = AgentClient::connect_uds(place).await;
            agent.map(AgentClient::into_inner).map_err(not_reached)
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
