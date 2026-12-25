//! An SSH agent for tests, at a place of its own. It holds throw-away keys and
//! does as it is told. The tests of `gwz-ssh` use it too.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use russh::keys::ssh_key::Signature;
use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use russh::keys::{PrivateKey, PublicKeyBase64, signature::Signer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const FAILURE: u8 = 5;
const LIST: u8 = 11;
const KEYS: u8 = 12;
const SIGN: u8 = 13;
const SIGNATURE: u8 = 14;

/// What it does when it is asked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mood {
    Signs,
    /// Never answers.
    Silent,
    /// Lists its keys, and is then silent.
    SilentWhenAskedToSign,
    /// Lists its keys, and does not sign with them.
    Refuses,
    /// Announces more keys than it sends.
    Babbles,
    /// Ends the conversation when it is asked.
    Leaves,
}

pub struct StandIn {
    pub place: PathBuf,
    /// How many conversations were begun with it.
    pub asked: Arc<AtomicUsize>,
}

/// The same key for the same number.
pub fn key(number: u8) -> PrivateKey {
    let secret = Ed25519PrivateKey::from_bytes(&[number; 32]);
    Ed25519Keypair::from(secret).into()
}

/// Starts one in the runtime this is called in. `folder` is for its socket.
pub fn start(folder: &Path, keys: Vec<PrivateKey>, mood: Mood) -> StandIn {
    let asked = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&asked);
    let place = listen(folder, move |line| {
        count.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(serve(line, keys.clone(), mood));
    });
    StandIn { place, asked }
}

async fn serve<L: AsyncRead + AsyncWrite + Unpin>(mut line: L, keys: Vec<PrivateKey>, mood: Mood) {
    while let Ok(length) = line.read_u32().await {
        let mut request = vec![0; length as usize];
        if line.read_exact(&mut request).await.is_err() {
            return;
        }
        let answer = match (mood, request[0]) {
            (Mood::Leaves, _) => return,
            (Mood::Silent, _) | (Mood::SilentWhenAskedToSign, SIGN) => std::future::pending().await,
            (Mood::Babbles, _) => vec![KEYS, 0, 0, 0, 5, 1],
            (_, LIST) => list(&keys),
            (Mood::Signs, SIGN) => sign(&keys, &request[1..]),
            _ => vec![FAILURE],
        };
        let mut framed = Vec::new();
        put(&mut framed, &answer);
        if line.write_all(&framed).await.is_err() {
            return;
        }
    }
}

fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    to.extend((bytes.len() as u32).to_be_bytes());
    to.extend(bytes);
}

fn list(keys: &[PrivateKey]) -> Vec<u8> {
    let mut answer = vec![KEYS];
    answer.extend((keys.len() as u32).to_be_bytes());
    for key in keys {
        put(&mut answer, &key.public_key().public_key_bytes());
        put(&mut answer, b"throw-away");
    }
    answer
}

fn sign(keys: &[PrivateKey], request: &[u8]) -> Vec<u8> {
    let mut rest = request;
    let mut next = || {
        let (length, more) = rest.split_at(4);
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        let (field, more) = more.split_at(length);
        rest = more;
        field
    };
    let (wanted, data) = (next(), next());
    let found = keys
        .iter()
        .find(|key| key.public_key().public_key_bytes() == wanted);
    let Some(key) = found else {
        return vec![FAILURE];
    };
    let signature: Signature = Signer::sign(key, data);
    let mut answer = vec![SIGNATURE];
    put(&mut answer, &Vec::<u8>::try_from(signature).unwrap());
    answer
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

        /// A place where nothing answers.
        pub fn nowhere(folder: &Path) -> PathBuf {
            let name = folder.to_string_lossy().replace(['\\', '/', ':'], "-");
            PathBuf::from(format!(r"\\.\pipe\gwz-test{name}"))
        }

        fn listen(folder: &Path, serve: impl Fn(NamedPipeServer) + Send + 'static) -> PathBuf {
            let place = nowhere(folder);
            let mut options = ServerOptions::new();
            let mut next = options.first_pipe_instance(true).create(&place).unwrap();
            let name = place.clone();
            tokio::spawn(async move {
                while next.connect().await.is_ok() {
                    let more = ServerOptions::new().create(&name).unwrap();
                    serve(std::mem::replace(&mut next, more));
                }
            });
            place
        }
    } else {
        use tokio::net::{UnixListener, UnixStream};

        /// A place where nothing answers.
        pub fn nowhere(folder: &Path) -> PathBuf {
            folder.join("agent")
        }

        fn listen(folder: &Path, serve: impl Fn(UnixStream) + Send + 'static) -> PathBuf {
            let place = nowhere(folder);
            let listener = UnixListener::bind(&place).unwrap();
            tokio::spawn(async move {
                while let Ok((line, _)) = listener.accept().await {
                    serve(line);
                }
            });
            place
        }
    }
}
