//! Which identities are offered, and that a server takes what is signed with
//! them. The key files come from `ssh-keygen`; every key is made up here.

mod stand_in;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use gwz_connect::{CallContext, Cancel, IdentityKind};
use gwz_credentials::{
    AgentError, AgentPlace, Identities, IdentitiesError, Identity, KeyFile, KeyFileError,
};
use gwz_process::Program;
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::{KeypairData, SkEd25519};
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate};
use russh::server::{Auth, Config, Handler, PublicKeyOffer, VerifiedPublicKey, run_stream};
use russh::{Error, client};
use stand_in::{Held, Mood, blob, key, made, odd_keys, start};

const PASSPHRASE: &str = "not told";

/// A folder that goes with the test, for keys and the socket of an agent.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("gwz-ids-{}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir(&folder).unwrap();
        Self(folder)
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path
    }

    /// A new key file from `ssh-keygen`, with its `.pub` beside it.
    fn made(&self, name: &str, passphrase: &str, options: &[&str]) -> PathBuf {
        let path = self.0.join(name);
        let deadline = Instant::now() + Duration::from_secs(60);
        let made = Program::new("ssh-keygen")
            .args(["-q", "-C", "a comment", "-N", passphrase, "-f"])
            .arg(&path)
            .args(options)
            .run(&CallContext::new(Cancel::new(), Some(deadline)), 1 << 16)
            .unwrap();
        let said = String::from_utf8_lossy(&made.stderr);
        assert!(made.status.success(), "{name}: {said}");
        path
    }

    fn read(&self, path: impl AsRef<Path>) -> Result<KeyFile, KeyFileError> {
        KeyFile::read(path.as_ref(), &self.0)
    }
}

/// No agent may be asked where this is used.
fn nobody() -> AgentPlace {
    AgentPlace::Only(PathBuf::from("no agent"))
}

fn text(key: &PublicKey) -> String {
    Identity::from(key.clone()).public().to_owned()
}

/// A server that takes one identity, and what it saw.
#[derive(Clone)]
struct Server {
    takes: Identity,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn auth(&self, matches: bool) -> Result<Auth, Error> {
        Ok(match matches {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }
}

impl Handler for Server {
    type Error = Error;

    async fn auth_publickey_offered(
        &mut self,
        _: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Error> {
        self.seen.lock().unwrap().push(text(offer.public_key));
        // Told of a certificate, too, this gets its key.
        let takes = self.takes.offer().public_key();
        self.auth(takes.key_data() == offer.public_key.key_data())
    }

    async fn auth_publickey(&mut self, _: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Error> {
        let algorithm = key.algorithm.to_string();
        self.seen.lock().unwrap().push(algorithm);
        self.auth(text(key.public_key) == self.takes.public())
    }

    async fn auth_openssh_certificate(
        &mut self,
        _: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Error> {
        self.auth(Identity::from(certificate.clone()) == self.takes)
    }
}

struct Trusting;

impl client::Handler for Trusting {
    type Error = Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Error> {
        Ok(true)
    }
}

/// Offers all of `identities` to a server that takes `takes`: which one it took,
/// and what it saw. RSA signs with `hash`.
async fn sign_in(
    identities: &mut Identities,
    takes: &Identity,
    hash: Option<HashAlg>,
) -> (Option<Identity>, Vec<String>) {
    let server = Server {
        takes: takes.clone(),
        seen: Arc::default(),
    };
    let seen = Arc::clone(&server.seen);
    let mut config = Config::default();
    config.keys.push(key(99));
    config.auth_rejection_time = Duration::ZERO;
    config.max_auth_attempts = 100;
    let (near, far) = tokio::io::duplex(1 << 16);
    let far = tokio::spawn(run_stream(Arc::new(config), far, server));
    let mut session = client::connect_stream(Arc::default(), near, Trusting)
        .await
        .unwrap();
    let _far = far.await.unwrap().unwrap();
    for identity in identities.offers().to_vec() {
        let answer = match identity.offer().clone() {
            AgentIdentity::PublicKey { key, .. } => {
                let answer = session.authenticate_publickey_with("git", key, hash, identities);
                answer.await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let answer =
                    session.authenticate_certificate_with("git", certificate, hash, identities);
                answer.await
            }
        };
        if answer.unwrap().success() {
            return (Some(identity), seen.lock().unwrap().clone());
        }
    }
    (None, seen.lock().unwrap().clone())
}

#[tokio::test]
async fn a_server_takes_every_kind_and_form_of_key_file() {
    let folder = Folder::new("forms");
    for (kind, size) in [
        ("ed25519", "256"),
        ("ecdsa", "256"),
        ("ecdsa", "384"),
        ("ecdsa", "521"),
        ("rsa", "2048"),
    ] {
        for form in ["RFC4716", "PEM", "PKCS8"] {
            // The `ssh-keygen` of macOS cannot write this, and others write it as RFC4716.
            if kind == "ed25519" && form != "RFC4716" {
                continue;
            }
            let name = format!("{kind}{size}{form}");
            let path = folder.made(&name, "", &["-t", kind, "-b", size, "-m", form]);
            let public = folder.read(path.with_extension("pub")).unwrap();
            let written = fs::read_to_string(&path).unwrap();
            for (how, written) in [
                ("as written", written.clone()),
                ("CRLF", written.replace('\n', "\r\n")),
                (
                    "text around it",
                    format!("some text: here\n\n{written}\nmore\n"),
                ),
                ("no last line end", written.trim_end().to_owned()),
            ] {
                let file = folder.read(folder.write("form", written));
                let file = file.unwrap_or_else(|error| panic!("{name}, {how}: {error}"));
                assert_eq!(file.identity(), public.identity(), "{name}, {how}");
            }
            let file = folder.read(&path).unwrap();
            let mut found = Identities::find(Some(&file), &nobody()).await.unwrap();
            assert_eq!(found.kind(), IdentityKind::KeyFile);
            let hashes: &[(_, &str)] = match kind {
                "rsa" => &[
                    (Some(HashAlg::Sha512), "rsa-sha2-512"),
                    (Some(HashAlg::Sha256), "rsa-sha2-256"),
                    (None, "ssh-rsa"),
                ],
                _ => &[(None, public.identity().public().split(' ').next().unwrap())],
            };
            for (hash, algorithm) in hashes {
                let (taken, seen) = sign_in(&mut found, public.identity(), *hash).await;
                assert_eq!(
                    taken.as_ref(),
                    Some(public.identity()),
                    "{name} {algorithm}"
                );
                assert_eq!(seen.last().unwrap(), algorithm, "{name}");
            }
        }
    }
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        /// Opens the file so that nobody else can while this lasts.
        fn lock(path: &Path) -> Option<fs::File> {
            use std::os::windows::fs::OpenOptionsExt;
            let file = fs::OpenOptions::new().read(true).share_mode(0).open(path);
            Some(file.unwrap())
        }
    } else {
        /// Puts a link to itself there, which root cannot read either.
        fn lock(path: &Path) -> Option<fs::File> {
            fs::remove_file(path).unwrap();
            std::os::unix::fs::symlink(path, path).unwrap();
            None
        }
    }
}

/// As the `ssh-keygen` of macOS writes P-256 in PKCS#8: the curve is described,
/// not named, and the key itself says nothing of it.
#[tokio::test]
async fn a_key_whose_curve_is_only_described_is_read() {
    let hex = |text: &str| -> Vec<u8> {
        let digits: Vec<_> = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let byte = |pair: &[u8]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
        digits.chunks(2).map(byte).collect()
    };
    let curve = "308201030607 2a8648ce3d0201 3081f7 020101 302c 06072a8648ce3d0101
        022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff 305b
        0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc
        04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
        031500c49d360886e704936a6678e1139d26b7819f7e90
        0441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
        4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
        022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551 020101";
    let folder = Folder::new("described");
    // A secret is written without the zeros that it begins with.
    for (secret, lengths) in [
        (32, ["30820133", "0427", "3025"]),
        (31, ["30820132", "0426", "3024"]),
    ] {
        let [all, envelope, key] = lengths;
        let secret = format!("020101 04{secret:02x} {}", "07".repeat(secret));
        let key = hex(&format!("{all} 020100 {curve} {envelope} {key} {secret}"));
        let body = Base64::encode_string(&key);
        let text = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        let file = folder.read(folder.write("key", text)).unwrap();
        let taken = file.identity().clone();
        assert!(taken.public().starts_with("ecdsa-sha2-nistp256 "));
        let mut found = Identities::find(Some(&file), &nobody()).await.unwrap();
        assert_eq!(sign_in(&mut found, &taken, None).await.0, Some(taken));
    }
}

#[test]
fn a_file_that_is_no_use_says_why() {
    let folder = Folder::new("no-use");
    let whole = fs::read_to_string(folder.made("whole", "", &["-t", "ed25519"])).unwrap();
    let cut = folder.write("cut", &whole[..whole.len() / 2]);
    let garbled = folder.write("garbled", whole.replace("AAA", "*"));
    let device = Held::in_device(1).1;
    let device = SkEd25519::new(device.key_data().sk_ed25519().unwrap().clone(), 1, [7; 8]);
    let device = PrivateKey::new(KeypairData::SkEd25519(device.unwrap()), "").unwrap();
    let device = folder.write("device", device.to_openssh(Default::default()).unwrap());
    let old = "-----BEGIN DSA PRIVATE KEY-----\nMAA=\n-----END DSA PRIVATE KEY-----\n";
    let big = folder.write("big", whole.clone() + &"\n".repeat(1 << 20));
    for path in [
        &cut,
        &garbled,
        &big,
        &folder.0,
        &folder.write("empty", ""),
        &folder.write("text", "hello"),
    ] {
        let error = folder.read(path).unwrap_err();
        assert!(matches!(error, KeyFileError::NotAKey), "{path:?} {error:?}");
    }
    for path in [device, folder.write("dsa", old)] {
        let error = folder.read(&path).unwrap_err();
        assert!(
            matches!(error, KeyFileError::Unsupported),
            "{path:?} {error:?}"
        );
    }
    let locked = folder.write("locked", &whole);
    let _lock = lock(&locked);
    let error = folder.read(&locked).unwrap_err();
    assert!(matches!(error, KeyFileError::Unreadable(_)), "{error:?}");
    let missing = folder.read("~/nowhere").unwrap_err();
    assert!(matches!(missing, KeyFileError::Missing), "{missing:?}");
    assert!(matches!(
        folder.read("").unwrap_err(),
        KeyFileError::Missing
    ));
}

#[test]
fn a_passphrase_has_an_error_of_its_own() {
    let folder = Folder::new("passphrase");
    for (kind, form) in [
        ("ed25519", "RFC4716"),
        ("rsa", "RFC4716"),
        ("rsa", "PEM"),
        ("rsa", "PKCS8"),
        ("ecdsa", "PEM"),
    ] {
        let path = folder.made(
            &format!("{kind}{form}"),
            PASSPHRASE,
            &["-t", kind, "-m", form],
        );
        let error = folder.read(&path).unwrap_err();
        assert!(
            matches!(error, KeyFileError::Encrypted),
            "{kind} {form} {error:?}"
        );
        assert!(error.to_string().contains("ssh-add"));
        // Its public half is no secret, and selects the key in the agent.
        folder.read(path.with_extension("pub")).unwrap();
    }
}

#[test]
fn the_file_is_read_anew_and_the_home_folder_is_the_one_given() {
    let folder = Folder::new("sch\u{fc}ssel-\u{9375}");
    let first = folder.made("eins-\u{e9}", "", &["-t", "ed25519"]);
    let second = folder.made("zwei", "", &["-t", "ed25519"]);
    let one = folder.read("~/eins-\u{e9}").unwrap();
    assert_eq!(one.identity(), folder.read(&first).unwrap().identity());
    fs::copy(&second, &first).unwrap();
    let two = folder.read("~/eins-\u{e9}").unwrap();
    assert_ne!(one.identity(), two.identity());
    assert_eq!(
        two.identity(),
        folder.read("~/zwei.pub").unwrap().identity()
    );
    // Another person's home is not looked up.
    assert!(matches!(
        folder.read("~git/zwei").unwrap_err(),
        KeyFileError::Missing
    ));

    let written = fs::read_to_string(&second).unwrap();
    let shown = format!("{two:?} {} {:?}", two.identity(), two.identity());
    let fingerprint = "ssh-ed25519 SHA256:";
    assert!(
        two.identity().to_string().starts_with(fingerprint),
        "{shown}"
    );
    for line in written.lines().filter(|line| line.len() > 20) {
        assert!(!shown.contains(line), "{shown}");
    }
    assert!(!shown.contains("comment"), "{shown}");
}

#[tokio::test]
async fn all_of_the_agent_is_offered_in_its_order() {
    let folder = Folder::new("all");
    let rsa = made(&folder.0, "rsa", "rsa", "2048");
    let curves = ["256", "384", "521"].map(|bits| made(&folder.0, bits, "ecdsa", bits));
    let certificate = certified(4);
    let (device, touched) = Held::in_device(5);
    let mut held = vec![
        key(3).into(),
        rsa.clone().into(),
        Held::certified(key(4), &certificate),
        device,
        key(1).into(),
    ];
    let mut expected: Vec<Identity> = vec![
        key(3).public_key().clone().into(),
        rsa.public_key().clone().into(),
        certificate.into(),
        touched.into(),
        key(1).public_key().clone().into(),
    ];
    for curve in curves {
        expected.push(curve.public_key().clone().into());
        held.push(curve.into());
    }
    let agent = start(&folder.0, held, Mood::Signs);
    let place = AgentPlace::Only(agent.place.clone());
    let mut found = Identities::find(None, &place).await.unwrap();
    assert_eq!(found.offers(), expected);
    assert_eq!(found.kind(), IdentityKind::Agent);
    for one in &expected {
        for hash in [Some(HashAlg::Sha512), Some(HashAlg::Sha256), None] {
            let (taken, _) = sign_in(&mut found, one, hash).await;
            assert_eq!(taken.as_ref(), Some(one), "{one} {hash:?}");
        }
        found.prove(one).await.unwrap();
    }
    let nobody = Identity::from(key(9).public_key().clone());
    assert!(found.prove(&nobody).await.unwrap_err().is_refusal());
    assert_eq!(sign_in(&mut found, &nobody, None).await.0, None);

    let empty = Folder::new("empty");
    let agent = start(&empty.0, Vec::<Held>::new(), Mood::Signs);
    let error = Identities::find(None, &AgentPlace::Only(agent.place))
        .await
        .unwrap_err();
    assert!(matches!(error, IdentitiesError::NoKeys), "{error:?}");
}

#[tokio::test]
async fn what_is_no_signature_proves_nothing() {
    for mood in [
        Mood::Refuses,
        Mood::SignsNonsense,
        Mood::LeavesWhenAskedToSign,
    ] {
        let folder = Folder::new(&format!("proof-{mood:?}"));
        let agent = start(&folder.0, vec![key(1)], mood);
        let place = AgentPlace::Only(agent.place);
        let mut found = Identities::find(None, &place).await.unwrap();
        let one = found.offers()[0].clone();
        assert!(found.prove(&one).await.is_err(), "{mood:?}");
    }
    let folder = Folder::new("proof-file");
    let path = folder.made("private", "", &["-t", "rsa", "-b", "2048"]);
    let file = folder.read(&path).unwrap();
    let mut found = Identities::find(Some(&file), &nobody()).await.unwrap();
    let one = found.offers()[0].clone();
    found.prove(&one).await.unwrap();
}

/// A certificate for the key `number`.
fn certified(number: u8) -> Certificate {
    let mut builder = Builder::new(
        [7; 16],
        *key(number).public_key().key_data().ed25519().unwrap(),
        0,
        u64::MAX - 1,
    )
    .unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.valid_principal("git").unwrap();
    builder.sign(&key(98)).unwrap()
}

#[tokio::test]
async fn a_chosen_identity_is_the_only_one() {
    let folder = Folder::new("chosen");
    let certificate = certified(2);
    let held = vec![
        key(1).into(),
        key(2).into(),
        Held::certified(key(2), &certificate),
        key(2).into(),
    ];
    let agent = start(&folder.0, held, Mood::Signs);
    let place = AgentPlace::Only(agent.place.clone());
    let asked = || agent.asked.load(Ordering::SeqCst);

    // A private key: the agent is not asked, also when the server knows only its keys.
    let private = folder.made("private", "", &["-t", "ed25519"]);
    let file = folder.read(&private).unwrap();
    let mine = file.identity().clone();
    let mut found = Identities::find(Some(&file), &place).await.unwrap();
    assert_eq!(found.offers(), std::slice::from_ref(&mine));
    let first = Identity::from(key(1).public_key().clone());
    let (taken, seen) = sign_in(&mut found, &first, None).await;
    assert_eq!((taken, seen), (None, vec![mine.public().to_owned()]));
    assert_eq!(asked(), 0);

    // A public key, and a certificate for the same key, each selects itself.
    let public = key(2).public_key().to_openssh().unwrap();
    let certificate = certificate.to_openssh().unwrap();
    for line in [public, certificate] {
        let text = format!("# a comment\r\n\r\n{line} and a name\r\n");
        let file = folder.read(folder.write("chosen.pub", text)).unwrap();
        let chosen = file.identity().clone();
        let mut found = Identities::find(Some(&file), &place).await.unwrap();
        assert_eq!(found.offers(), std::slice::from_ref(&chosen));
        assert_eq!(found.kind(), IdentityKind::Agent);
        assert_eq!(sign_in(&mut found, &chosen, None).await.0, Some(chosen));
        assert_eq!(sign_in(&mut found, &first, None).await.0, None);
    }

    // One that the agent does not hold: no other takes its place, nor the file beside it.
    let file = folder.read(private.with_extension("pub")).unwrap();
    let error = Identities::find(Some(&file), &place).await.unwrap_err();
    assert!(matches!(error, IdentitiesError::NotInAgent), "{error:?}");
    let file = folder.read(private.with_extension("pub")).unwrap();
    let error = Identities::find(Some(&file), &nobody()).await.unwrap_err();
    assert!(
        matches!(
            error,
            IdentitiesError::Agent(AgentError::NotReached(_) | AgentError::NoPipe)
        ),
        "{error:?}"
    );
}

/// The library gives up the whole list for one of these.
#[tokio::test]
async fn a_key_that_cannot_be_used_does_not_spoil_the_others() {
    let folder = Folder::new("odd");
    let mine: Identity = key(1).public_key().clone().into();
    let public = folder.write("mine.pub", key(1).public_key().to_openssh().unwrap());
    let mut rows: Vec<_> = odd_keys().into_iter().map(Held::odd).collect();
    // As `ssh-keygen -C` writes it in Latin-1.
    rows.push(Held::from(key(2)).commented(b"Andr\xe9"));
    let certificate = Held::certified(key(3), &certified(3));
    rows.push(certificate.commented(b"\xff"));
    for (number, odd) in rows.into_iter().enumerate() {
        let readable = usize::from(number >= odd_keys().len());
        let folder = Folder::new(&format!("odd-{number}"));
        let held = vec![odd.clone(), Held::from(key(1)).commented(b"\xe9")];
        let agent = start(&folder.0, held, Mood::Signs);
        let place = AgentPlace::Only(agent.place);
        let mut found = Identities::find(None, &place).await.unwrap();
        assert_eq!(found.offers().len(), 1 + readable, "{number}");
        assert_eq!(found.unusable(), 1 - readable, "{number}");
        let taken = sign_in(&mut found, &mine, None).await.0;
        assert_eq!(taken.as_ref(), Some(&mine), "{number}");

        let chosen = folder.read(&public).unwrap();
        let mut found = Identities::find(Some(&chosen), &place).await.unwrap();
        let taken = sign_in(&mut found, &mine, None).await.0;
        assert_eq!(taken.as_ref(), Some(&mine), "{number}, chosen");
    }
    let nothing = Folder::new("odd-only");
    let held = odd_keys().into_iter().map(Held::odd).collect();
    let agent = start(&nothing.0, held, Mood::Signs);
    let place = AgentPlace::Only(agent.place);
    let error = Identities::find(None, &place).await.unwrap_err();
    assert!(matches!(error, IdentitiesError::NoUsableKeys), "{error:?}");
    let chosen = folder.read(&public).unwrap();
    let error = Identities::find(Some(&chosen), &place).await.unwrap_err();
    assert!(matches!(error, IdentitiesError::NotInAgent), "{error:?}");
}

#[tokio::test]
async fn the_kind_of_a_key_steers_no_terminal() {
    let folder = Folder::new("steers");
    let kinds = [
        "k\x1b[31m@example.com",
        "k\u{9b}31m@example.com",
        "good@example.com",
    ];
    let held = kinds.map(|kind| Held::odd(blob(kind, &[b"key"])));
    let agent = start(&folder.0, held.to_vec(), Mood::Signs);
    let found = Identities::find(None, &AgentPlace::Only(agent.place)).await;
    let found = found.unwrap();
    let shown = format!("{found:?} {}", found.offers().last().unwrap());
    assert!(!shown.contains(char::is_control), "{shown:?}");
    assert!(shown.contains(" good@example.com SHA256:"), "{shown}");
}
