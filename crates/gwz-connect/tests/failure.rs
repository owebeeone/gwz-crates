//! What a failure shows of the server's words.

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
    let long = self::shown("\u{e9}".repeat(100_000).as_bytes());
    assert!(long.ends_with("\u{e9}..."));
    assert_eq!(long.chars().filter(|c| *c == '\u{e9}').count(), 500);
    assert!(self::shown(b"\xff\xfe").contains('\u{fffd}'));
}
