//! What a failure shows of the server's words, and of the error underneath.

use std::io;

use gwz_connect::{Failure, FailureKind};

fn shown(words: &[u8]) -> String {
    let failure = Failure::new(FailureKind::ServerRefused, "refused").with_server_words(words);
    assert!(!format!("{failure:?}").contains("server said"));
    failure.to_string()
}

#[test]
fn the_servers_words_are_shown_as_its_own() {
    assert_eq!(
        shown(b"ERROR: Repository not found.\r\n\r\nfatal: gone\n"),
        "refused. The server said: ERROR: Repository not found. fatal: gone"
    );
    for nothing in [&b""[..], b" \r\n\0"] {
        assert_eq!(shown(nothing), "refused");
    }
}

#[test]
fn no_word_steers_a_terminal_or_floods_it() {
    let shown = shown("a\x1b[2Jb\u{9b}1mc\u{202e}d\u{2066}e\x07\u{e9}".as_bytes());
    assert_eq!(shown, "refused. The server said: a [2Jb 1mc d e \u{e9}");
    let invisible = "a\u{61c}b\u{feff}c\u{e0041}d\u{fff9}e\u{fffb}f\u{e007f}g";
    let shown = self::shown(invisible.as_bytes());
    assert_eq!(shown, "refused. The server said: a b c d e f g");
    let long = self::shown("\u{e9}".repeat(100_000).as_bytes());
    assert!(long.ends_with("\u{e9}..."));
    assert_eq!(long.chars().filter(|c| *c == '\u{e9}').count(), 500);
    assert!(self::shown(b"\xff\xfe").contains('\u{fffd}'));
}

#[test]
fn a_limit_on_open_files_is_named_as_the_cause() {
    let code = if cfg!(windows) { 10024 } else { 24 };
    let refused = |source| {
        let failure = Failure::new(FailureKind::SignInRefused, "no SSH agent answers");
        failure.with_source(source)
    };
    let full = io::Error::from_raw_os_error(code);
    let below = Failure::new(FailureKind::Unreachable, "below").with_source(full);
    let failure = refused(io::Error::other(below));
    assert_eq!(failure.kind(), FailureKind::Busy);
    assert!(failure.to_string().contains("open no more files"));
    let other = refused(io::ErrorKind::NotFound.into());
    assert_eq!(other.kind(), FailureKind::SignInRefused);
    assert_eq!(other.to_string(), "no SSH agent answers");
}
