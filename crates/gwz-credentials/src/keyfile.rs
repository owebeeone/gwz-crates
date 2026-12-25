//! SSH key files, private and public.

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use base64ct::{Base64, Encoding};
use russh::keys::pkcs8::decode_pkcs8;
use russh::keys::ssh_key::{self, private::KeypairData};
use russh::keys::{Certificate, Error as LibraryError, PrivateKey, PublicKey};

use crate::Identity;
use crate::secret::Wiped;

/// The largest file that is looked into. Keys are far smaller.
const LIMIT: u64 = 1 << 20;

/// The key file that a user chose. What it holds decides what it means, not its
/// name: a private key signs by itself, and a public key, as in a `.pub` file,
/// selects that one key of the SSH agent.
///
/// Read it again before each use, for the file may have been replaced. The
/// private key is overwritten when this is dropped, and so is what the file held
/// while it was read, as far as safe code can.
pub struct KeyFile {
    pub(crate) identity: Identity,
    pub(crate) private: Option<Box<PrivateKey>>,
}

impl KeyFile {
    /// Reads the file at `path`, where a `~` at the start is the folder `home`.
    ///
    /// Private keys are read in the forms of OpenSSH and of PEM (`RSA`, `EC` and
    /// plain `PRIVATE KEY`): Ed25519, ECDSA and RSA. It never waits for a person,
    /// so one with a passphrase is refused.
    pub fn read(path: &Path, home: &Path) -> Result<Self, KeyFileError> {
        let path = match path.strip_prefix("~") {
            Ok(rest) => home.join(rest),
            Err(_) => path.to_owned(),
        };
        // Looked at before it is opened, which waits if it is a pipe.
        let found = fs::metadata(&path)?;
        if !found.is_file() || found.len() > LIMIT {
            return Err(KeyFileError::NotAKey);
        }
        // Never grown, for that leaves a copy behind.
        let mut text = Wiped(Vec::with_capacity(found.len() as usize + 1));
        File::open(path)?
            .take(found.len())
            .read_to_end(&mut text.0)?;
        parse(&text.0)
    }

    /// The key, without anything secret.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyFile")
            .field("identity", &self.identity)
            .field("private", &self.private.is_some())
            .finish()
    }
}

fn parse(text: &[u8]) -> Result<KeyFile, KeyFileError> {
    let mut lines = text
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .map(<[u8]>::trim_ascii);
    // Others can come first, such as the curve that `openssl ecparam` writes.
    let label = lines.by_ref().find_map(|line| {
        let label = line.strip_prefix(b"-----BEGIN ")?.strip_suffix(b"-----")?;
        label.ends_with(b"PRIVATE KEY").then_some(label)
    });
    let Some(label) = label else {
        return public(text);
    };
    let mut body = Wiped(Vec::with_capacity(text.len()));
    for line in lines.take_while(|line| !line.starts_with(b"-----END ")) {
        if !line.contains(&b':') {
            body.0.extend(line);
        } else if line.ends_with(b"ENCRYPTED") {
            return Err(KeyFileError::Encrypted);
        }
    }
    let key = private(label, &mut body.0)?;
    Ok(KeyFile {
        identity: PublicKey::from(key.public_key().key_data().clone()).into(),
        private: Some(Box::new(key)),
    })
}

/// The key in `body`, the text between the lines that name `label`.
fn private(label: &[u8], body: &mut [u8]) -> Result<PrivateKey, KeyFileError> {
    if label == b"ENCRYPTED PRIVATE KEY" {
        return Err(KeyFileError::Encrypted);
    }
    let body = Base64::decode_in_place(body).map_err(|_| KeyFileError::NotAKey)?;
    let key = match label {
        b"OPENSSH PRIVATE KEY" => PrivateKey::from_bytes(body)?,
        b"RSA PRIVATE KEY" => decode_pkcs8(&rsa_in_pkcs8(body).0, None)?,
        b"EC PRIVATE KEY" | b"PRIVATE KEY" => decode_pkcs8(body, None)?,
        _ => return Err(KeyFileError::Unsupported),
    };
    match key.key_data() {
        KeypairData::Encrypted(_) => Err(KeyFileError::Encrypted),
        KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) | KeypairData::Rsa(_) => Ok(key),
        _ => Err(KeyFileError::Unsupported),
    }
}

/// `key`, an RSA key as PKCS#1 has it, in the envelope of PKCS#8. The library
/// reads PKCS#1 only from text, and leaves copies of that behind.
fn rsa_in_pkcs8(key: &[u8]) -> Wiped {
    const VERSION_AND_KIND: &[u8] = &[
        2, 1, 0, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0,
    ];
    let head = |tag, length: usize| {
        let bytes = length.to_be_bytes();
        let bytes = &bytes[length.leading_zeros() as usize / 8..];
        match length {
            0..128 => vec![tag, length as u8],
            _ => [&[tag, 0x80 | bytes.len() as u8], bytes].concat(),
        }
    };
    let inner = head(4, key.len());
    let outer = head(0x30, VERSION_AND_KIND.len() + inner.len() + key.len());
    Wiped([&outer, VERSION_AND_KIND, &inner, key].concat())
}

/// The key in the first line that is no comment, as in a `.pub` file.
fn public(text: &[u8]) -> Result<KeyFile, KeyFileError> {
    let text = str::from_utf8(text).map_err(|_| KeyFileError::NotAKey)?;
    let mut lines = text.lines().map(str::trim);
    let line = lines
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or(KeyFileError::NotAKey)?;
    let certificate = line
        .split_whitespace()
        .next()
        .is_some_and(|kind| kind.ends_with("-cert-v01@openssh.com"));
    let identity = match certificate {
        true => Certificate::from_openssh(line).map(Identity::from),
        false => PublicKey::from_openssh(line).map(Identity::from),
    };
    Ok(KeyFile {
        identity: identity.map_err(|_| KeyFileError::NotAKey)?,
        private: None,
    })
}

/// Why a key file cannot be used. The text names no file and holds nothing of it.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyFileError {
    /// There is no such file.
    Missing,
    /// The system does not let it be read.
    Unreadable(io::Error),
    /// It is protected by a passphrase.
    Encrypted,
    /// It holds a key of a kind that GWZ does not sign with.
    Unsupported,
    /// It is no file, or holds no key in a form that GWZ reads.
    NotAKey,
}

impl From<io::Error> for KeyFileError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::Missing,
            _ => Self::Unreadable(error),
        }
    }
}

impl From<LibraryError> for KeyFileError {
    fn from(error: LibraryError) -> Self {
        match error {
            LibraryError::UnknownAlgorithm(_) => Self::Unsupported,
            LibraryError::SshKey(error) => error.into(),
            _ => Self::NotAKey,
        }
    }
}

impl From<ssh_key::Error> for KeyFileError {
    fn from(error: ssh_key::Error) -> Self {
        match error {
            ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
                Self::Unsupported
            }
            _ => Self::NotAKey,
        }
    }
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "the chosen SSH key file does not exist",
            Self::Unreadable(_) => "the chosen SSH key file cannot be read",
            Self::Encrypted => {
                "the chosen SSH key file has a passphrase, which GWZ does not ask for; add the \
                 key to the SSH agent with ssh-add, and choose its .pub file instead"
            }
            Self::Unsupported => {
                "the chosen SSH key file holds a key of a kind that GWZ cannot sign with; use an \
                 Ed25519, ECDSA or RSA key, or one in the SSH agent through its .pub file"
            }
            Self::NotAKey => {
                "the chosen SSH key file holds no key that GWZ can read; it takes private keys \
                 in the forms of OpenSSH and PEM, and .pub files"
            }
        })
    }
}

impl Error for KeyFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unreadable(error) => Some(error),
            _ => None,
        }
    }
}
