//! An SSH agent for tests, at a place of its own. It holds throw-away keys and
//! does as it is told. The tests of `gwz-ssh` use it too.

// Each of the tests that share it needs a part of it.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use gwz_connect::{CallContext, Cancel};
use gwz_process::Program;
use russh::keys::ssh_key::Signature;
use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use russh::keys::ssh_key::public::SkEd25519;
use russh::keys::{
    Certificate, HashAlg, PrivateKey, PublicKey, PublicKeyBase64, signature::Signer,
};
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
    /// Lists its keys, and signs so that nobody can use it.
    SignsNonsense,
    /// Lists its keys, and ends the conversation when it is asked to sign.
    LeavesWhenAskedToSign,
    /// As when a person has to allow it.
    SignsLate(Duration),
    /// Announces more keys than it sends.
    Babbles,
    /// Ends the conversation when it is asked.
    Leaves,
}

pub struct StandIn {
    pub place: PathBuf,
    /// How many conversations were begun with it.
    pub asked: Arc<AtomicUsize>,
    /// What it holds, for the conversations that begin from now on.
    pub held: Arc<Mutex<Vec<Held>>>,
    /// What it does, for the conversations that begin from now on.
    pub mood: Arc<Mutex<Mood>>,
}

/// The same key for the same number.
pub fn key(number: u8) -> PrivateKey {
    let secret = Ed25519PrivateKey::from_bytes(&[number; 32]);
    Ed25519Keypair::from(secret).into()
}

/// A new key of a kind that `key` cannot make, from `ssh-keygen`, which writes it
/// as `name` in `folder`.
pub fn made(folder: &Path, name: &str, kind: &str, bits: &str) -> PrivateKey {
    let path = folder.join(name);
    let deadline = Instant::now() + Duration::from_secs(60);
    let made = Program::new("ssh-keygen")
        .args(["-q", "-N", "", "-t", kind, "-b", bits, "-f"])
        .arg(&path)
        .run(&CallContext::new(Cancel::new(), Some(deadline)), 1 << 16)
        .unwrap();
    assert!(made.status.success(), "{name}: {made:?}");
    PrivateKey::from_openssh(std::fs::read(path).unwrap()).unwrap()
}

/// A key as it is listed, and what signs for it.
#[derive(Clone)]
pub struct Held {
    listed: Vec<u8>,
    comment: Vec<u8>,
    key: PrivateKey,
    /// It is in a device, whose signatures say so.
    device: bool,
    /// The agent refuses to sign with it.
    locked: bool,
}

/// What the kinds of security keys that `ssh` makes are for.
const DEVICE: &str = "ssh:";

impl Held {
    pub fn locked(key: PrivateKey) -> Self {
        let locked = true;
        Self {
            locked,
            ..key.into()
        }
    }

    /// Lists this, whatever it is, and signs nothing for it.
    pub fn odd(listed: Vec<u8>) -> Self {
        Self {
            listed,
            ..Self::locked(key(0))
        }
    }

    pub fn commented(self, comment: &[u8]) -> Self {
        let comment = comment.to_vec();
        Self { comment, ..self }
    }

    /// The key `number` as if a security key held it.
    pub fn in_device(number: u8) -> (Self, PublicKey) {
        let key = key(number);
        let public = SkEd25519::new(*key.public_key().key_data().ed25519().unwrap(), DEVICE);
        let public = PublicKey::from(public);
        let listed = public.public_key_bytes();
        let device = true;
        (
            Self {
                listed,
                key,
                device,
                comment: Vec::new(),
                locked: false,
            },
            public,
        )
    }

    pub fn certified(key: PrivateKey, certificate: &Certificate) -> Self {
        let listed = certificate.to_bytes().unwrap();
        Self {
            listed,
            ..key.into()
        }
    }
}

impl From<PrivateKey> for Held {
    fn from(key: PrivateKey) -> Self {
        let listed = key.public_key().public_key_bytes();
        Self {
            listed,
            comment: b"throw-away".into(),
            key,
            device: false,
            locked: false,
        }
    }
}

/// A key of `kind`, which holds these fields.
pub fn blob(kind: &str, fields: &[&[u8]]) -> Vec<u8> {
    let mut blob = Vec::new();
    put(&mut blob, kind.as_bytes());
    for field in fields {
        put(&mut blob, field);
    }
    blob
}

/// Keys that `ssh-add` and agents take and the SSH library cannot read.
pub fn odd_keys() -> Vec<Vec<u8>> {
    let point = [&[4][..], &[7; 64]].concat();
    vec![
        blob("ssh-ed448", &[&[7; 57]]),
        blob("ecdsa-sha2-brainpoolP256r1", &[b"brainpoolP256r1", &point]),
        blob("sk-ssh-ed25519-cert-v01@openssh.com", &[&[7; 32]]),
        blob("ssh-rsa-cert-v01@openssh.com", &[&[7; 32], &[1, 0, 1]]),
        blob("ssh-rsa", &[&[1, 0, 1], &[]]),
        Vec::new(),
        vec![0, 0, 1],
    ]
}

/// Starts one in the runtime this is called in. `folder` is for its socket.
pub fn start(folder: &Path, keys: Vec<impl Into<Held>>, mood: Mood) -> StandIn {
    let keys: Vec<Held> = keys.into_iter().map(Into::into).collect();
    let held = Arc::new(Mutex::new(keys));
    let keys = Arc::clone(&held);
    let asked = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&asked);
    let mood = Arc::new(Mutex::new(mood));
    let now = Arc::clone(&mood);
    let place = listen(folder, move |line| {
        count.fetch_add(1, Ordering::SeqCst);
        let (keys, mood) = (keys.lock().unwrap().clone(), *now.lock().unwrap());
        tokio::spawn(serve(line, keys, mood));
    });
    StandIn {
        place,
        asked,
        held,
        mood,
    }
}

async fn serve<L: AsyncRead + AsyncWrite + Unpin>(mut line: L, keys: Vec<Held>, mood: Mood) {
    while let Ok(length) = line.read_u32().await {
        let mut request = vec![0; length as usize];
        if line.read_exact(&mut request).await.is_err() {
            return;
        }
        let answer = match (mood, request[0]) {
            (Mood::Leaves, _) | (Mood::LeavesWhenAskedToSign, SIGN) => return,
            (Mood::Silent, _) | (Mood::SilentWhenAskedToSign, SIGN) => std::future::pending().await,
            (Mood::Babbles, _) => vec![KEYS, 0, 0, 0, 5, 1],
            (_, LIST) => list(&keys),
            (Mood::SignsNonsense, SIGN) => vec![SIGNATURE, 0, 0, 0, 9, 1],
            (Mood::Signs, SIGN) => sign(&keys, &request[1..]),
            (Mood::SignsLate(time), SIGN) => {
                tokio::time::sleep(time).await;
                sign(&keys, &request[1..])
            }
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

fn list(keys: &[Held]) -> Vec<u8> {
    let mut answer = vec![KEYS];
    answer.extend((keys.len() as u32).to_be_bytes());
    for key in keys {
        put(&mut answer, &key.listed);
        put(&mut answer, &key.comment);
    }
    answer
}

fn sign(keys: &[Held], request: &[u8]) -> Vec<u8> {
    let mut rest = request;
    let mut next = || {
        let (length, more) = rest.split_at(4);
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        let (field, more) = more.split_at(length);
        rest = more;
        field
    };
    let (wanted, data) = (next(), next());
    let hash = match rest[3] {
        2 => Some(HashAlg::Sha256),
        4 => Some(HashAlg::Sha512),
        _ => None,
    };
    let find = |held: &&Held| held.listed == wanted && !held.locked;
    let Some(held) = keys.iter().find(find) else {
        return vec![FAILURE];
    };
    let signature = if held.device {
        // Touched, and for the seventh time.
        let proof = [1, 0, 0, 0, 7];
        let application = digest(&SHA256, DEVICE.as_bytes());
        let data = digest(&SHA256, data);
        let signed = [application.as_ref(), &proof, data.as_ref()].concat();
        let signature: Signature = Signer::sign(&held.key, &signed);
        let mut blob = Vec::new();
        put(&mut blob, b"sk-ssh-ed25519@openssh.com");
        put(&mut blob, signature.as_bytes());
        [blob, proof.to_vec()].concat()
    } else {
        let signature: Signature = match held.key.key_data() {
            KeypairData::Rsa(key) => Signer::sign(&(key, hash), data),
            key => Signer::sign(key, data),
        };
        signature.try_into().unwrap()
    };
    let mut answer = vec![SIGNATURE];
    put(&mut answer, &signature);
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
        use std::hash::{DefaultHasher, Hash, Hasher};
        use tokio::net::{UnixListener, UnixStream};

        /// A place where nothing answers. It is beside the folder and its name is short,
        /// however long that of the test is: a socket's path has at most 103 bytes on macOS.
        pub fn nowhere(folder: &Path) -> PathBuf {
            let mut name = DefaultHasher::new();
            folder.hash(&mut name);
            std::env::temp_dir().join(format!("gwz-{:x}", name.finish()))
        }

        /// Removes the socket when nobody listens any more.
        struct Place(PathBuf);

        impl Drop for Place {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        fn listen(folder: &Path, serve: impl Fn(UnixStream) + Send + 'static) -> PathBuf {
            let place = nowhere(folder);
            let listener = UnixListener::bind(&place).unwrap();
            let bound = Place(place.clone());
            tokio::spawn(async move {
                let _bound = bound;
                while let Ok((line, _)) = listener.accept().await {
                    serve(line);
                }
            });
            place
        }
    }
}
