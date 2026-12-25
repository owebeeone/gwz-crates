use std::fs;

use aws_lc_rs::hmac;
use base64ct::{Base64, Encoding};
use gwz_connect::FailureKind;
use russh::keys::{Algorithm, PublicKey, ssh_key::public::Ed25519PublicKey};

use super::KnownHosts;

fn key(number: u8) -> PublicKey {
    Ed25519PublicKey([number; 32]).into()
}

/// The two words that tell a key.
fn words(number: u8) -> String {
    key(number).to_openssh().unwrap()
}

fn hashed(name: &str) -> String {
    let salt = [7; 20];
    let secret = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
    let hash = hmac::sign(&secret, name.as_bytes());
    let [salt, hash] = [&salt[..], hash.as_ref()].map(Base64::encode_string);
    format!("|1|{salt}|{hash}")
}

fn read(name: &str, text: Option<&[u8]>, host: &str, port: u16) -> KnownHosts {
    let name = format!("gwz-known-{}-{name}", std::process::id());
    let file = std::env::temp_dir().join(name);
    if let Some(text) = text {
        fs::write(&file, text).unwrap();
    }
    let known = KnownHosts::read(&file, host, port).unwrap();
    let _ = fs::remove_file(&file);
    known
}

/// What is said of the key 1.
fn answer(known: &KnownHosts) -> &'static str {
    match known.check(&key(1)) {
        Ok(()) => "yes",
        Err(failure) => {
            let unlisted = failure.kind() == FailureKind::UnknownServer;
            assert!(unlisted || failure.kind() == FailureKind::ServerIdentity);
            let text = failure.to_string();
            assert_eq!(unlisted, text.contains("not in"), "{text}");
            let answers = [
                ("not in", "unlisted"),
                ("changed", "changed"),
                ("revoked", "revoked"),
            ];
            answers
                .iter()
                .find(|(part, _)| text.contains(part))
                .unwrap()
                .1
        }
    }
}

/// The same answers as GWZ 1.0.22 gave for the same lines on 2026-12-25, but where
/// a row says `differs`.
#[test]
fn it_gives_the_answers_of_the_release_before() {
    let (right, other) = (words(1), words(2));
    let raw = right.split(' ').nth(1).unwrap();
    let port = "[h.invalid]:2222";
    let rows = [
        (format!("{port} {right}\n"), "yes"),
        (format!("h.invalid {right}\n"), "yes"),
        (format!("{} {right}\n", hashed(port)), "yes"),
        (format!("{} {right}\n", hashed("h.invalid")), "yes"),
        (String::new(), "unlisted"),
        (format!("[other.invalid]:2222 {right}\n"), "unlisted"),
        (format!("[h.invalid]:2223 {right}\n"), "unlisted"),
        (
            format!("{} {right}\n", hashed("[h.invalid]:2223")),
            "unlisted",
        ),
        (format!("{port} {other}\n"), "changed"),
        (format!("{} {other}\n", hashed(port)), "changed"),
        (format!("{port} {other}\nh.invalid {right}\n"), "yes"),
        (format!("{port} {right}\nh.invalid {other}\n"), "yes"),
        (format!("{port} {other}\n{port} {right}\n"), "yes"),
        (format!("example.invalid,{port},x {right}\n"), "yes"),
        (
            format!("  {port}\t {}  a comment\n", right.replace(' ', "\t ")),
            "yes",
        ),
        (format!("{port} {right} comment\r\n"), "yes"),
        (format!("{port} {right}"), "yes"),
        (format!("# {port} {other}\n\n{port} {right}\n"), "yes"),
        (format!("#{port} {right}\n"), "unlisted"),
        (format!("*.invalid {right}\n"), "unlisted"),
        (format!("[h.*]:2222 {right}\n"), "unlisted"),
        (format!("!{port} {right}\n"), "unlisted"),
        (format!("@cert-authority {port} {right}\n"), "unlisted"),
        (format!("{port} ssh-dss {raw}\n"), "yes"),
        // Differs: the release took the end of the line for a part of the key.
        (format!("{port} {right}\r\n"), "yes"),
        // Differs: the release then read none of the file.
        (format!("garbage\n{port} {right}\na b\n"), "yes"),
        (
            format!("|1|x {right}\n|1|!|! {right}\n{port} {right}\n"),
            "yes",
        ),
        // Differs: the release told capitals from small letters, which DNS does not.
        (format!("[H.Invalid]:2222 {right}\n"), "yes"),
        // Differs: the release passed over the mark, and accepted the key.
        (
            format!("@revoked {port} {right}\n{port} {right}\n"),
            "revoked",
        ),
        (format!("@revoked {port} {other}\n{port} {right}\n"), "yes"),
        (format!("@revoked * {right}\n{port} {right}\n"), "revoked"),
        (
            format!("{port} {right}\n@revoked x,*.invalid {right}\n"),
            "revoked",
        ),
        // Whether or not the pattern fits: a key that is revoked somewhere is no
        // good here.
        (
            format!("@revoked other.? {right}\n{port} {right}\n"),
            "revoked",
        ),
        (format!("@revoked * {other}\n{port} {right}\n"), "yes"),
        (format!("@revoked other {right}\n{port} {right}\n"), "yes"),
    ];
    for (text, expected) in &rows {
        let known = read("rows", Some(text.as_bytes()), "h.invalid", 2222);
        assert_eq!(answer(&known), *expected, "{text}");
    }
    assert_eq!(answer(&read("none", None, "h.invalid", 22)), "unlisted");
    let latin = [b"\xe9 x y\n", format!("h.invalid {right}\n").as_bytes()].concat();
    let known = read("latin", Some(&latin), "h.invalid", 22);
    assert_eq!(answer(&known), "yes", "text that is not UTF-8");
}

/// As in the release before, by running it on 2026-12-26. OpenSSH's own programs
/// compare the text.
#[test]
fn an_ipv6_address_matches_however_it_is_written() {
    let right = words(1);
    for (line, port, expected) in [
        ("::1", 22, "yes"),
        ("0:0:0:0:0:0:0:1", 2222, "yes"),
        ("[0::1]:2222", 2222, "yes"),
        ("[0::1]:2222", 22, "unlisted"),
        ("::2", 22, "unlisted"),
    ] {
        let text = format!("{line} {right}\n");
        let known = read("ipv6", Some(text.as_bytes()), "::1", port);
        assert_eq!(answer(&known), expected, "{line} {port}");
    }
}

/// A server has keys of several kinds, and shows the first that both sides want.
#[test]
fn it_asks_for_the_kinds_that_are_listed() {
    let ask = |text: &str| {
        let known = read("kinds", Some(text.as_bytes()), "h.invalid", 22);
        let kinds = known.kinds();
        kinds.iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let rsa = ["rsa-sha2-512", "rsa-sha2-256"];
    assert_eq!(ask("h.invalid ssh-rsa A\n"), rsa);
    let both = ask("h.invalid ssh-rsa A\nh.invalid ssh-ed25519 B\n");
    assert_eq!(both, [&["ssh-ed25519"], &rsa[..]].concat());
    let all = ask("");
    assert!(
        all.len() > 5 && all.contains(&"ecdsa-sha2-nistp256".to_owned()),
        "{all:?}"
    );
    assert_eq!(
        ask("h.invalid ssh-dss A\n"),
        all,
        "a kind that is not supported"
    );
    assert_eq!(ask("other.invalid ssh-rsa A\n"), all);
    assert_eq!(all[0], Algorithm::Ed25519.to_string());
}

#[test]
fn a_file_that_cannot_be_read_is_not_an_empty_one() {
    let name = format!("gwz-known-{}-folder", std::process::id());
    let folder = std::env::temp_dir().join(name);
    fs::create_dir(&folder).unwrap();
    let read = KnownHosts::read(&folder, "h.invalid", 22);
    fs::remove_dir(&folder).unwrap();
    let failure = read.err().expect("it was read");
    assert_eq!(failure.kind(), FailureKind::ServerIdentity);
    assert!(failure.to_string().contains("cannot be read"), "{failure}");
}
