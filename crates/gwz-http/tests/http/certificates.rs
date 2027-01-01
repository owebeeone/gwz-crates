//! Which servers are trusted, and what old encryption is told as.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use gwz_connect::{Failure, FailureKind};
use gwz_http::{Http, Limits, Settings};
use rcgen::{BasicConstraints, ExtendedKeyUsagePurpose, IsCa};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{HandshakeKind, ServerConfig, ServerConnection};
use std::sync::Arc;

use crate::far::{
    Folder, HOST, Held, Mode, address, authority, good, issued, list, made, self_signed, serve,
    settings, trusted, without_alternative_name,
};

/// Whether the system checks certificates here, not this crate.
const SYSTEM: bool = cfg!(any(windows, target_os = "macos"));

/// A list from a server that shows `shown`, by a connector that was named `named`.
fn reached(shown: &Held, named: Option<&PathBuf>) -> Result<(), Failure> {
    let server = serve(Mode::Tls(shown.server()), good);
    let connector = Http::new(settings(named, Limits::default()));
    list(&connector, &server.address("r")).map(drop)
}

fn refused(result: Result<(), Failure>, why: &str) {
    let failure = result.expect_err(why);
    assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
    assert!(failure.to_string().contains(why), "{why}: {failure}");
}

const UNTRUSTED: &str = "not trusted";
const WRONG_NAME: &str = "not for this host name";
const OUT_OF_DATE: &str = "out of date";

#[test]
fn a_server_of_a_named_authority_is_trusted_and_no_other() {
    let folder = Folder::new("authority");
    let ca = authority("the test's authority");
    let named = folder.write("ca.pem", &ca.cert.pem());
    reached(&issued(&ca, HOST, -1, 100), Some(&named)).unwrap();
    refused(reached(&issued(&ca, HOST, -1, 100), None), UNTRUSTED);
    let other = authority("another authority");
    refused(
        reached(&issued(&other, HOST, -1, 100), Some(&named)),
        UNTRUSTED,
    );
    refused(
        reached(&issued(&ca, "other.example", -1, 100), Some(&named)),
        WRONG_NAME,
    );
    refused(
        reached(&issued(&ca, HOST, -10, -1), Some(&named)),
        OUT_OF_DATE,
    );
    refused(
        reached(&issued(&ca, HOST, 2, 100), Some(&named)),
        OUT_OF_DATE,
    );
}

/// H5: what `openssl req -x509` makes by default, named in a file.
#[test]
fn a_self_signed_certificate_is_taken_if_it_is_the_one_named() {
    let folder = Folder::new("self-signed");
    let name = |file: &str, held: &Held| folder.write(file, &held.cert.pem());
    let own = self_signed(HOST, -1, 100, true);
    let named = name("own.pem", &own);
    reached(&own, Some(&named)).unwrap();
    refused(reached(&own, None), UNTRUSTED);
    let other = name("other.pem", &self_signed(HOST, -1, 100, true));
    refused(reached(&own, Some(&other)), UNTRUSTED);
    let wrong = self_signed("other.example", -1, 100, true);
    refused(
        reached(&wrong, Some(&name("wrong.pem", &wrong))),
        WRONG_NAME,
    );
    let old = self_signed(HOST, -10, -1, true);
    refused(reached(&old, Some(&name("old.pem", &old))), OUT_OF_DATE);
    // The default gives it no purpose. macOS wants one; so keep to what it does.
    let plain = self_signed(HOST, -1, 100, false);
    let result = reached(&plain, Some(&name("plain.pem", &plain)));
    match cfg!(target_os = "macos") {
        true => refused(result, UNTRUSTED),
        false => result.unwrap(),
    }
}

/// Browsers have not looked at the common name for years, and rustls never has. Windows
/// still does; so keep to what it does.
#[test]
fn a_host_in_the_common_name_alone_counts_only_for_windows() {
    let folder = Folder::new("common-name");
    let shown = without_alternative_name(HOST);
    let named = folder.write("own.pem", &shown.cert.pem());
    let result = reached(&shown, Some(&named));
    match (cfg!(windows), SYSTEM) {
        (true, _) => result.unwrap(),
        (_, true) => refused(result, "certificate"),
        _ => refused(result, "in subjectAltName"),
    }
}

#[test]
fn a_named_file_that_cannot_be_read_names_its_variable_and_not_itself() {
    let folder = Folder::new("unreadable");
    let server = serve(Mode::Tls(trusted("unreadable-server").server), good);
    let empty = folder.write("secret-name.pem", "nothing");
    let gone = folder.0.join("secret-name.gone");
    for (git, variable) in [(true, "GIT_SSL_CAINFO"), (false, "SSL_CERT_FILE")] {
        for file in [&empty, &gone] {
            let mut settings = settings(None, Limits::default());
            match git {
                true => settings.git_ssl_cainfo = Some(file.clone()),
                false => settings.ssl_cert_file = Some(file.clone()),
            }
            let failure = list(&Http::new(settings), &server.address("r")).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::BadSetting, "{failure}");
            let shown = format!("{failure} {failure:?}");
            assert!(shown.contains(variable), "{shown}");
            assert!(!shown.contains("secret-name"), "{shown}");
        }
    }
}

/// For a program that lives long.
#[test]
fn a_named_file_that_comes_late_is_read_by_the_next_exchange() {
    let folder = Folder::new("late");
    let one = trusted("late-server");
    let server = serve(Mode::Tls(one.server.clone()), good);
    let late = folder.0.join("late.pem");
    let connector = Http::new(settings(Some(&late), Limits::default()));
    for _ in 0..2 {
        let failure = list(&connector.for_operation(), &server.address("r")).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::BadSetting, "{failure}");
    }
    std::fs::copy(&one.file, &late).unwrap();
    list(&connector.for_operation(), &server.address("r")).unwrap();
    // And then no more.
    std::fs::remove_file(&late).unwrap();
    list(&connector.for_operation(), &server.address("r")).unwrap();
}

#[test]
fn the_files_of_both_variables_are_trusted() {
    let [one, other] = ["both-one", "both-other"].map(trusted);
    let both = Settings {
        ssl_cert_file: Some(other.file.clone()),
        ..settings(Some(&one.file), Limits::default())
    };
    let [first, second] = [&one, &other].map(|it| serve(Mode::Tls(it.server.clone()), good));
    let connector = Http::new(both);
    for server in [&first, &second] {
        list(&connector, &server.address("r")).unwrap();
    }
    // Each one alone.
    let only = Settings {
        ssl_cert_file: Some(other.file.clone()),
        ..settings(None, Limits::default())
    };
    let connector = Http::new(only);
    list(&connector, &second.address("r")).unwrap();
    let failure = list(&connector, &first.address("r")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
    // One that is gone is told, whatever the other one is.
    let gone = Settings {
        ssl_cert_file: Some(other.folder.0.join("gone")),
        ..settings(Some(&one.file), Limits::default())
    };
    let failure = list(&Http::new(gone), &first.address("r")).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::BadSetting, "{failure}");
    assert!(failure.to_string().contains("SSL_CERT_FILE"), "{failure}");
}

/// Where the system does not check, a folder holds certificates under hashed names,
/// and a narrowed one is all that is trusted.
#[test]
fn a_named_folder_is_read_as_openssl_reads_it() {
    if SYSTEM {
        println!("skipped: the system checks certificates here, and has no such folder");
        return;
    }
    let folder = Folder::new("hashed");
    let ca = authority("the test's authority");
    let shown = issued(&ca, HOST, -1, 100);
    let server = serve(Mode::Tls(shown.server()), good);
    let mut named = settings(None, Limits::default());
    named.ssl_cert_dir = Some(folder.0.clone().into_os_string());
    let reach = || list(&Http::new(named.clone()), &server.address("r"));
    folder.write("ca.pem", &ca.cert.pem());
    let failure = reach().unwrap_err();
    assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
    folder.write("0123abcd.0", &ca.cert.pem());
    reach().unwrap();
}

#[test]
fn certificates_are_read_once_for_a_connector() {
    let trust = trusted("once");
    let server = serve(Mode::Tls(trust.server.clone()), good);
    let connector = Http::new(settings(Some(&trust.file), Limits::default()));
    let clone = connector.clone();
    list(&connector, &server.address("r")).unwrap();
    std::fs::remove_file(&trust.file).unwrap();
    server.seen.hang_up();
    std::thread::sleep(std::time::Duration::from_millis(20));
    list(&clone, &server.address("r")).unwrap();
    assert_eq!(server.seen.connections(), 2);
    let new = Http::new(settings(Some(&trust.file), Limits::default()));
    assert!(list(&new, &server.address("r")).is_err());
}

#[test]
fn a_named_certificate_that_is_no_authority_vouches_for_no_other() {
    let folder = Folder::new("no-authority");
    let purpose = [ExtendedKeyUsagePurpose::ServerAuth];
    let ca = authority("the test's authority");
    for (file, is_ca, by) in [
        ("unsaid.pem", IsCa::NoCa, None),
        ("said.pem", IsCa::ExplicitNoCa, None),
        ("leaf.pem", IsCa::NoCa, Some(&ca)),
    ] {
        // Windows lets one that signs itself and does not say vouch: that is its rule.
        if cfg!(windows) && file == "unsaid.pem" {
            continue;
        }
        let named = made("a.example", is_ca, &purpose, by);
        let written = folder.write(file, &named.cert.pem());
        let forged = made(HOST, IsCa::NoCa, &purpose, Some(&named));
        refused(reached(&forged, Some(&written)), UNTRUSTED);
    }
}

/// The certificate a server shows, saved and named, whoever issued it. Windows wants
/// the issuer too.
#[test]
fn a_named_certificate_of_an_authority_that_is_not_named_is_taken() {
    let folder = Folder::new("leaf");
    let ca = authority("the test's authority");
    let shown = issued(&ca, HOST, -1, 100);
    let named = folder.write("leaf.pem", &shown.cert.pem());
    let result = reached(&shown, Some(&named));
    match cfg!(windows) {
        true => refused(result, UNTRUSTED),
        false => result.unwrap(),
    }
    let old = issued(&ca, HOST, -10, -1);
    let named = folder.write("old.pem", &old.cert.pem());
    let result = reached(&old, Some(&named));
    refused(
        result,
        if cfg!(windows) {
            "certificate"
        } else {
            OUT_OF_DATE
        },
    );
    let other = issued(&ca, "other.example", -1, 100);
    let named = folder.write("other.pem", &other.cert.pem());
    let result = reached(&other, Some(&named));
    refused(
        result,
        if cfg!(windows) {
            "certificate"
        } else {
            WRONG_NAME
        },
    );
}

#[test]
fn a_named_certificate_for_clients_only_is_no_server() {
    let folder = Folder::new("clients");
    let authority = IsCa::Ca(BasicConstraints::Unconstrained);
    let shown = made(
        HOST,
        authority,
        &[ExtendedKeyUsagePurpose::ClientAuth],
        None,
    );
    let named = folder.write("own.pem", &shown.cert.pem());
    refused(reached(&shown, Some(&named)), UNTRUSTED);
}

const BROKEN: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

#[test]
fn an_entry_that_is_no_certificate_is_passed_over() {
    let folder = Folder::new("broken");
    let ca = authority("the test's authority");
    let shown = issued(&ca, HOST, -1, 100);
    let both = folder.write("both.pem", &format!("{BROKEN}{}", ca.cert.pem()));
    reached(&shown, Some(&both)).unwrap();
    let alone = folder.write("alone.pem", BROKEN);
    let failure = reached(&shown, Some(&alone)).unwrap_err();
    assert_eq!(failure.kind(), FailureKind::BadSetting, "{failure}");
    assert!(failure.to_string().contains("GIT_SSL_CAINFO"), "{failure}");
}

/// macOS puts the certificate's name into its words, where numbers are looked for.
#[test]
fn a_name_in_a_certificate_does_not_say_why_it_is_refused() {
    let shown = self_signed("x-67818.example", -1, 100, true);
    refused(reached(&shown, None), UNTRUSTED);
}

/// A server that shows a certificate and has another key.
#[derive(Debug)]
struct Stolen(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for Stolen {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

#[test]
fn a_server_without_the_key_of_its_certificate_is_refused() {
    let folder = Folder::new("stolen");
    let ca = authority("the test's authority");
    let own = self_signed(HOST, -1, 100, true);
    let shown = issued(&ca, HOST, -1, 100);
    let by_authority = (&shown, folder.write("ca.pem", &ca.cert.pem()));
    let by_itself = (&own, folder.write("own.pem", &own.cert.pem()));
    for (held, named) in [by_authority, by_itself] {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let wrong = rcgen::KeyPair::generate().unwrap().serialize_der();
            let wrong = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(wrong));
            let wrong = provider.key_provider.load_private_key(wrong).unwrap();
            let shown = vec![held.cert.der().clone()];
            let resolver = Stolen(Arc::new(rustls::sign::CertifiedKey::new(shown, wrong)));
            let config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(resolver));
            let server = serve(Mode::Tls(Arc::new(config)), good);
            let connector = Http::new(settings(Some(&named), Limits::default()));
            let failure = list(&connector, &server.address("r")).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::ServerIdentity, "{failure}");
        }
    }
}

/// Where the system does not check: a folder counts also when a file is named, and a
/// certificate of its own that it holds is taken as one from a file is.
#[test]
fn a_named_folder_counts_beside_a_file() {
    if SYSTEM {
        println!("skipped: the system checks certificates here, and has no such folder");
        return;
    }
    let folder = Folder::new("both-named");
    let (in_folder, in_file) = (authority("one"), authority("two"));
    let own = self_signed(HOST, -1, 100, true);
    folder.write("0123abcd.0", &in_folder.cert.pem());
    folder.write("0123abcd.1", &own.cert.pem());
    let mut named = settings(
        Some(&folder.write("file.pem", &in_file.cert.pem())),
        Limits::default(),
    );
    named.ssl_cert_dir = Some(folder.0.clone().into_os_string());
    let connector = Http::new(named);
    for shown in [
        issued(&in_folder, HOST, -1, 100),
        issued(&in_file, HOST, -1, 100),
        own,
    ] {
        let server = serve(Mode::Tls(shown.server()), good);
        list(&connector, &server.address("r")).unwrap();
    }
}

/// A server of Python's `ssl`, which can offer what rustls cannot. It prints its port
/// and then takes connections until it is ended.
const OLD: &str = r#"
import socket, ssl, sys
kind, cert, key = sys.argv[1:4]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
context.set_ciphers("ALL:@SECLEVEL=0")
if kind == "tls11":
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_1
else:
    context.maximum_version = context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-ECDSA-AES128-SHA256:@SECLEVEL=0")
listener = socket.create_server(("127.0.0.1", 0))
print(listener.getsockname()[1], flush=True)
while True:
    connection, _ = listener.accept()
    try:
        context.wrap_socket(connection, server_side=True).recv(1)
    except OSError as error:
        print(error, file=sys.stderr, flush=True)
"#;

struct Python(Child);

impl Drop for Python {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The first Python that serves. On Windows a `python3` may start and be none.
fn python(kind: &str, cert: &PathBuf, key: &PathBuf) -> Option<(Python, u16)> {
    ["python3", "python"].iter().find_map(|name| {
        let mut command = Command::new(name);
        command.args(["-I", "-c", OLD, kind]).arg(cert).arg(key);
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = Python(command.spawn().ok()?);
        let mut port = String::new();
        let mut output = BufReader::new(child.0.stdout.take()?);
        output.read_line(&mut port).ok()?;
        Some((child, port.trim().parse().ok()?))
    })
}

#[test]
fn a_server_without_modern_encryption_is_refused_and_told_why() {
    let folder = Folder::new("old");
    let ca = authority("the test's authority");
    let held = issued(&ca, HOST, -1, 100);
    let named = folder.write("ca.pem", &ca.cert.pem());
    let cert = folder.write("server.pem", &held.cert.pem());
    let key = folder.write("server.key", &held.key.serialize_pem());
    for kind in ["tls11", "cbc"] {
        let Some((_server, port)) = python(kind, &cert, &key) else {
            println!("skipped {kind}: no Python here can offer it");
            continue;
        };
        let connector = Http::new(settings(Some(&named), Limits::default()));
        let text = format!("https://{HOST}:{port}/r");
        let failure = list(&connector, &address(&text)).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::Protocol, "{kind}: {failure}");
        assert!(failure.to_string().contains("too old"), "{kind}: {failure}");
    }
}

/// Else each connection to a server that takes X25519 and nothing newer, as GitHub's
/// do, costs one more way there and back.
#[test]
fn a_server_that_takes_x25519_need_not_ask_for_a_key() {
    let folder = Folder::new("key");
    let ca = authority("the test's authority");
    let held = issued(&ca, HOST, -1, 100);
    let named = folder.write("ca.pem", &ca.cert.pem());
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(held.key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![held.cert.der().clone()], key)
        .unwrap();
    let listener = TcpListener::bind((HOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut session = ServerConnection::new(Arc::new(config)).unwrap();
        while session.is_handshaking() {
            session.complete_io(&mut socket).unwrap();
        }
        session.handshake_kind()
    });
    let connector = Http::new(settings(Some(&named), Limits::default()));
    // The server goes after the greeting.
    list(&connector, &address(&format!("https://{HOST}:{port}/r"))).unwrap_err();
    assert_eq!(server.join().unwrap(), Some(HandshakeKind::Full));
}
