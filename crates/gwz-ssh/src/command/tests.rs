use gwz_connect::{FailureKind, Service};

use super::line;

#[test]
fn it_is_what_git_sends() {
    for (service, program) in [
        (Service::UploadPackList, "git-upload-pack"),
        (Service::UploadPack, "git-upload-pack"),
        (Service::ReceivePackList, "git-receive-pack"),
        (Service::ReceivePack, "git-receive-pack"),
    ] {
        let expected = format!("{program} '/a b/$(x)`y`;z.git'");
        assert_eq!(
            line(service, "/a b/$(x)`y`;z.git", false).unwrap(),
            expected
        );
    }
    for (path, unix, windows) in [
        ("it's", r"'it'\''s'", None),
        ("a!b", r"'a'\!'b'", Some(r"'a'\!'b'")),
        (r"C:\a", r"'C:'\\'a'", Some(r"'C:\a'")),
        ("a%PATH%b&c", "'a%PATH%b&c'", None),
        ("a\u{2019}b", "'a\u{2019}b'", None),
        ("~me/r", "'~me/r'", Some("'~me/r'")),
        ("\u{e9}", "'\u{e9}'", Some("'\u{e9}'")),
    ] {
        for (is_windows, expected) in [(false, Some(unix)), (true, windows)] {
            let found = line(Service::UploadPack, path, is_windows).ok();
            let expected = expected.map(|quoted| format!("git-upload-pack {quoted}"));
            assert_eq!(found, expected, "{path}, on Windows: {is_windows}");
        }
    }
}

#[test]
fn a_path_that_is_none_is_refused() {
    for path in [
        "",
        "-x",
        "--upload-pack=x",
        "a\nb",
        "a\0b",
        "a\rb",
        "a\u{85}b",
        "a\u{1b}b",
    ] {
        for windows in [false, true] {
            let failure = line(Service::ReceivePack, path, windows).unwrap_err();
            assert_eq!(failure.kind(), FailureKind::Protocol, "{path:?}");
        }
    }
}
