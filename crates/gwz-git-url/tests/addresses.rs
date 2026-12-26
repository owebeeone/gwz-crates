//! The shared list of addresses from the survey, on both platforms.

use gwz_git_url::{Address, Kind, Platform, Problem, parse};

/// One line per answer, holding everything the accessors give.
fn show(address: &Address) -> String {
    let mut line = format!("{:?}", address.kind())
        .replace("Invalid(", "Invalid ")
        .replace("Unsupported(", "Unsupported ")
        .replace([')', '"'], "");
    if let Some(host) = address.host() {
        line += &format!(" host={host}");
    }
    if let Some(port) = address.port() {
        line += &format!(" port={port}");
    }
    if address.has_password() {
        line += " password";
    }
    if !address.path().is_empty() {
        line += &format!(" path={}", address.path());
    }
    if address.written_path() != address.path() {
        line += &format!(" written={}", address.written_path());
    }
    if let Some(name) = address.repo_name() {
        line += &format!(" name={name}");
    }
    line
}

/// Text, the answer on Unix, and the Windows answer where it differs.
#[test]
fn shared_list() {
    let rows: &[(&str, &str, &str)] = &[
        (
            "https://h.invalid/o/r.git",
            "Https host=h.invalid path=/o/r.git name=r",
            "",
        ),
        (
            "https://user@h.invalid/o/r.git",
            "Https host=h.invalid path=/o/r.git name=r",
            "",
        ),
        (
            "https://u:pw@h.invalid/o/r.git",
            "Https host=h.invalid password path=/o/r.git name=r",
            "",
        ),
        (
            "https://h.invalid:443/o/r.git",
            "Https host=h.invalid port=443 path=/o/r.git name=r",
            "",
        ),
        (
            "https://h.invalid:8443/o/r",
            "Https host=h.invalid port=8443 path=/o/r name=r",
            "",
        ),
        (
            "https://H.Invalid/O/R",
            "Https host=h.invalid path=/O/R name=R",
            "",
        ),
        (
            "HTTPS://h.invalid/o/r",
            "Https host=h.invalid path=/o/r name=r",
            "",
        ),
        (
            "http://h.invalid/o/r",
            "Http host=h.invalid path=/o/r name=r",
            "",
        ),
        (
            "https://h.invalid",
            "Https host=h.invalid name=h.invalid",
            "",
        ),
        (
            "https://h.invalid/",
            "Https host=h.invalid path=/ name=h.invalid",
            "",
        ),
        ("https:///o/r", "Https host=o path=/r name=r", ""),
        ("https://", "Invalid NoHost", ""),
        (
            "https://:pw@h.invalid/r",
            "Https host=h.invalid password path=/r name=r",
            "",
        ),
        (
            "https://u%3Apw@h.invalid/r",
            "Https host=h.invalid path=/r name=r",
            "",
        ),
        (
            "https://u@x:pw@h.invalid/r",
            "Https host=h.invalid password path=/r name=r",
            "",
        ),
        (
            "https://h.invalid?a@b:c/r",
            "Https host=h.invalid path=?a@b:c/r name=r",
            "",
        ),
        (
            "https://h%2Einvalid/o/r%20x",
            "Https host=h.invalid path=/o/r%20x name=r%20x",
            "",
        ),
        ("https://[::1]/r", "Https host=::1 path=/r name=r", ""),
        (
            "https://[2001:db8::1]:8443/r",
            "Https host=2001:db8::1 port=8443 path=/r name=r",
            "",
        ),
        ("https://::1/r", "Invalid NoHost", ""),
        (
            "https://h.invalid:/r",
            "Https host=h.invalid path=/r name=r",
            "",
        ),
        ("https://h.invalid:port/r", "Invalid BadPort", ""),
        ("https://h.invalid:70000/r", "Invalid BadPort", ""),
        (
            "https://h.invalid:0/r",
            "Https host=h.invalid port=0 path=/r name=r",
            "",
        ),
        (
            "ssh://git@h.invalid/o/r.git",
            "Ssh host=h.invalid path=/o/r.git name=r",
            "",
        ),
        (
            "ssh://git@h.invalid:22/o/r.git",
            "Ssh host=h.invalid port=22 path=/o/r.git name=r",
            "",
        ),
        (
            "ssh://git@h.invalid:2222/o/r",
            "Ssh host=h.invalid port=2222 path=/o/r name=r",
            "",
        ),
        (
            "ssh://u:pw@h.invalid/r",
            "Ssh host=h.invalid password path=/r name=r",
            "",
        ),
        (
            "ssh://u%3Apw@h.invalid/r",
            "Ssh host=h.invalid password path=/r name=r",
            "",
        ),
        ("ssh://h.invalid", "Ssh host=h.invalid name=h.invalid", ""),
        (
            "ssh://h.invalid/~u/r",
            "Ssh host=h.invalid path=~u/r written=/~u/r name=r",
            "",
        ),
        (
            "ssh://h.invalid/a%20b",
            "Ssh host=h.invalid path=/a b written=/a%20b name=a%20b",
            "",
        ),
        (
            "ssh://[::1]:2222/r",
            "Ssh host=::1 port=2222 path=/r name=r",
            "",
        ),
        ("ssh://[git@::1]/r", "Ssh host=::1 path=/r name=r", ""),
        ("SSH://h.invalid/r", "Ssh host=h.invalid path=/r name=r", ""),
        (
            "ssh+git://h.invalid/r",
            "Ssh host=h.invalid path=/r name=r",
            "",
        ),
        (
            "git+ssh://h.invalid/r",
            "Ssh host=h.invalid path=/r name=r",
            "",
        ),
        ("git://h.invalid/r", "Git host=h.invalid path=/r name=r", ""),
        (
            "git://h.invalid:9999/r",
            "Git host=h.invalid port=9999 path=/r name=r",
            "",
        ),
        ("ftp://h.invalid/r", "Unsupported ftp", ""),
        ("foo://h.invalid/r", "Unsupported foo", ""),
        ("hg::https://h.invalid/r", "Unsupported hg", ""),
        (
            "git@h.invalid:o/r.git",
            "Scp host=h.invalid path=o/r.git name=r",
            "",
        ),
        ("h.invalid:o/r", "Scp host=h.invalid path=o/r name=r", ""),
        (
            "git@h.invalid:o/r@[x]",
            "Scp host=h.invalid path=o/r@[x] name=r@[x]",
            "",
        ),
        ("h.invalid:/o/r", "Scp host=h.invalid path=/o/r name=r", ""),
        ("h.invalid:~u/r", "Scp host=h.invalid path=~u/r name=r", ""),
        ("git@h.invalid:", "Scp host=h.invalid name=h.invalid", ""),
        (
            "git@h.invalid",
            "Local path=git@h.invalid name=git@h.invalid",
            "",
        ),
        ("@h.invalid:r", "Scp host=h.invalid path=r name=r", ""),
        (
            "u:pw@h.invalid:r",
            "Scp host=u path=pw@h.invalid:r name=r",
            "Local path=u:pw@h.invalid:r name=r",
        ),
        ("[::1]:r", "Scp host=::1 path=r name=r", ""),
        (
            "git@[2001:db8::1]:o/r",
            "Scp host=2001:db8::1 path=o/r name=r",
            "",
        ),
        (
            "[h.invalid:2222]:r",
            "Scp host=h.invalid port=2222 path=r name=r",
            "",
        ),
        ("H.Invalid:R", "Scp host=h.invalid path=R name=R", ""),
        ("file:///srv/r.git", "File path=/srv/r.git name=r", ""),
        (
            "file:///srv/a%20b",
            "File path=/srv/a b written=/srv/a%20b name=a%20b",
            "",
        ),
        (
            "file://h.invalid/srv/r",
            "File path=/srv/r name=r",
            "File path=//h.invalid/srv/r written=/srv/r name=r",
        ),
        ("file://localhost/srv/r", "File path=/srv/r name=r", ""),
        (
            "file:///C:/r",
            "File path=/C:/r name=r",
            "File path=C:/r written=/C:/r name=r",
        ),
        // As people write a drive: the host ends at a backslash on Windows too.
        (
            "file://E:\\folder\\repo",
            "File",
            "File path=E:\\folder\\repo written=\\folder\\repo name=repo",
        ),
        (
            "file://E:/folder\\repo.git",
            "File path=/folder\\repo.git name=repo",
            "File path=E:/folder\\repo.git written=/folder\\repo.git name=repo",
        ),
        (
            "file:///E:\\folder\\repo",
            "File path=/E:\\folder\\repo name=repo",
            "File path=E:\\folder\\repo written=/E:\\folder\\repo name=repo",
        ),
        (
            "file://h.invalid\\share\\r",
            "File",
            "File path=//h.invalid\\share\\r written=\\share\\r name=r",
        ),
        ("FILE:///srv/r", "Unsupported FILE", ""),
        ("file:/srv/r", "Scp host=file path=/srv/r name=r", ""),
        ("file:r", "Scp host=file path=r name=r", ""),
        ("file://", "File", ""),
        ("/srv/r.git", "Local path=/srv/r.git name=r", ""),
        ("./r", "Local path=./r name=r", ""),
        ("../r", "Local path=../r name=r", ""),
        ("r", "Local path=r name=r", ""),
        ("dir/sub", "Local path=dir/sub name=sub", ""),
        ("~/r", "Local path=~/r name=r", ""),
        ("dir/a:b", "Local path=dir/a:b name=b", ""),
        ("./a:b", "Local path=./a:b name=b", ""),
        (
            "C:/r",
            "Scp host=c path=/r name=r",
            "Local path=C:/r name=r",
        ),
        (
            "C:\\r",
            "Scp host=c path=\\r name=r",
            "Local path=C:\\r name=r",
        ),
        ("c:r", "Scp host=c path=r name=r", "Local path=c:r name=r"),
        // On Windows a drive path stays a path when its slash is doubled.
        (
            "C://work/r",
            "Unsupported C",
            "Local path=C://work/r name=r",
        ),
        (
            "\\\\server\\share\\r",
            "Local path=\\\\server\\share\\r name=r",
            "",
        ),
        ("//server/share/r", "Local path=//server/share/r name=r", ""),
        ("a:b", "Scp host=a path=b name=b", "Local path=a:b name=b"),
        ("local-dir", "Local path=local-dir name=local-dir", ""),
        ("exists:dir", "Scp host=exists path=dir name=dir", ""),
        ("dir/r/.git", "Local path=dir/r/.git name=r", ""),
        (
            "u@[h.invalid:2222]:r",
            "Scp host=h.invalid port=2222 path=r name=r",
            "",
        ),
        ("ssh://::1/r", "Ssh host=::1 path=/r name=r", ""),
        (
            "ssh://u:pw@h.invalid:2222/r",
            "Ssh host=h.invalid port=2222 password path=/r name=r",
            "",
        ),
        ("ssh://h.invalid:port/r", "Invalid BadPort", ""),
        ("h.invalid::r", "Unsupported h.invalid", ""),
        (
            "ssh://h.invalid/%zz",
            "Ssh host=h.invalid path=/%zz name=%zz",
            "",
        ),
        ("dir\\a:b", "Invalid BadHost", ""),
        (
            "\\\\?\\C:\\r",
            "Invalid BadHost",
            "Local path=\\\\?\\C:\\r name=r",
        ),
        ("", "Invalid Empty", ""),
        ("   ", "Local path=    name=   ", ""),
        ("  https://h.invalid/r  ", "Unsupported ", ""),
        ("https://h.invalid/r\n", "Invalid ControlCharacter", ""),
        (" git@h.invalid:r", "Scp host=h.invalid path=r name=r", ""),
        ("https://h.invalid/a\tb", "Invalid ControlCharacter", ""),
        (
            "git@h.invalid:a\nb",
            "Scp host=h.invalid path=a\nb name=a\nb",
            "",
        ),
        (":r", "Invalid NoHost", ""),
        ("://h.invalid/r", "Unsupported ", ""),
        ("-oProxyCommand=x:r", "Invalid BadHost", ""),
        ("ssh://-oProxyCommand=x/r", "Invalid BadHost", ""),
        (
            "https://u:pw@h.invalid:port/r",
            "Invalid BadPort password",
            "",
        ),
        ("ftp://u:pw@h.invalid/r", "Unsupported ftp password", ""),
        ("[::1:r", "Invalid BadHost", ""),
        ("ssh://h.invalid/%ff", "Invalid BadEncoding", ""),
        // A Windows domain user before the host: still SSH.
        (
            "CORP\\alice@h.invalid:repo.git",
            "Scp host=h.invalid path=repo.git name=repo",
            "",
        ),
        // SSH and git scheme names in any case, as 1.0.21 takes them.
        (
            "SSH+GIT://h.invalid/r",
            "Ssh host=h.invalid path=/r name=r",
            "",
        ),
        (
            "Git+SSH://h.invalid/r",
            "Ssh host=h.invalid path=/r name=r",
            "",
        ),
        ("GIT://h.invalid/r", "Git host=h.invalid path=/r name=r", ""),
        // What is escaped belongs to its part, for SSH too: a host holds no delimiter.
        (
            "ssh://u:p%2Fw@h.invalid/r",
            "Ssh host=h.invalid password path=/r name=r",
            "",
        ),
        (
            "ssh://u:p%40x%2F@h%2Einvalid:22/r",
            "Ssh host=h.invalid port=22 password path=/r name=r",
            "",
        ),
        ("ssh://h.invalid%2Fx/r", "Invalid BadHost", ""),
        ("ssh://u%40h.invalid/r", "Invalid BadHost", ""),
        ("ssh://h.invalid%3A22/r", "Invalid BadHost", ""),
        // Another program could take only the start of these for the host.
        ("ssh://github.com#.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com?.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com%23.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com%3f.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com%5c.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com%20.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com%252f.h.invalid/r", "Invalid BadHost", ""),
        ("ssh://github.com:1:2/r", "Invalid BadHost", ""),
        ("me@github.com#.h.invalid:r", "Invalid BadHost", ""),
        ("[me@github.com?.h.invalid:22]:r", "Invalid BadHost", ""),
        (
            "[me:pw@github.com/.h.invalid:22]:r",
            "Invalid BadHost password",
            "Invalid BadHost password",
        ),
        ("git://github.com#.h.invalid/r", "Invalid BadHost", ""),
        // In a user name they end nothing.
        (
            "ssh://a#b?c@h.invalid/r",
            "Ssh host=h.invalid path=/r name=r",
            "",
        ),
        ("ssh://%2DoProxyCommand=x/r", "Invalid BadHost", ""),
        ("ssh://%2Dx@h.invalid/r", "Invalid BadHost", ""),
        // A password may hold any character, a user name and a host may not.
        (
            "ssh://u:a%0Ab@h.invalid/r",
            "Ssh host=h.invalid password path=/r name=r",
            "",
        ),
        (
            "ssh://u%0Ab:a@h.invalid/r",
            "Invalid ControlCharacter password",
            "",
        ),
        (
            "ssh://u:%ff@h.invalid/r",
            "Invalid BadEncoding password",
            "",
        ),
        (
            "ssh://[fe80::1%25eth0]:22/r",
            "Ssh host=fe80::1%eth0 port=22 path=/r name=r",
            "",
        ),
        // A host never holds URL delimiters; brackets are for IPv6 only.
        ("https://h.invalid%2Fx/r", "Invalid BadHost", ""),
        ("https://h.invalid%40e/r", "Invalid BadHost", ""),
        ("https://a%3Ab/r", "Invalid BadHost", ""),
        ("https://a%5Cb/r", "Invalid BadHost", ""),
        ("https://[h.invalid]/r", "Invalid BadHost", ""),
        (
            "https://[fe80::1%25eth0]/r",
            "Https host=fe80::1%eth0 path=/r name=r",
            "",
        ),
        (
            "ssh://[h.invalid:22]:/r",
            "Ssh host=h.invalid port=22 path=/r name=r",
            "",
        ),
        (
            "ssh://a@b@[h.invalid:22]:/r",
            "Ssh host=h.invalid port=22 path=/r name=r",
            "",
        ),
        ("ssh://[::1]:/r", "Ssh host=::1 path=/r name=r", ""),
        // Hosts are not rewritten: no IDN or numeric IPv4 normalising.
        (
            "https://É.invalid/r",
            "Https host=É.invalid path=/r name=r",
            "",
        ),
        (
            "https://é.invalid/r",
            "Https host=é.invalid path=/r name=r",
            "",
        ),
        ("https://0x7f.1/r", "Https host=0x7f.1 path=/r name=r", ""),
        (
            "https://h.invalid\\@evil.invalid/r",
            "Https host=evil.invalid path=/r name=r",
            "",
        ),
        ("file:///%ff", "Invalid BadEncoding", ""),
    ];
    let mut wrong = Vec::new();
    for &(text, unix, windows) in rows {
        let windows = if windows.is_empty() { unix } else { windows };
        for (platform, expected) in [(Platform::Unix, unix), (Platform::Windows, windows)] {
            let address = parse(text, platform);
            let found = show(&address);
            if found != expected {
                wrong.push(format!(
                    "{text:?} {platform:?}: {found} (expected {expected})"
                ));
            }
            let local = matches!(address.kind(), Kind::Local | Kind::File);
            assert_eq!(address.local_path(), local.then(|| address.path()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn debug_and_problems_never_repeat_the_text() {
    for text in [
        "https://user:S3CRET@h.invalid/r",
        "ssh://S3CRET:x@h.invalid:S3CRET/r",
        "S3CRET:x@h.invalid:r",
        "https://u:S3/CRET@h.invalid/r",
        "S3CRET://u:S3CRET@h.invalid",
        "u:S3CRET@h.invalid://r",
    ] {
        let address = parse(text, Platform::Unix);
        let shown = format!("{address:?}");
        // A scheme name is the one piece of text that a kind holds.
        if !matches!(address.kind(), Kind::Unsupported(name) if name == "S3CRET") {
            assert!(!shown.contains("S3"), "{shown}");
        }
        if let Kind::Invalid(problem) = address.kind() {
            assert!(!problem.to_string().contains("S3"));
        }
    }
    assert_eq!(
        parse("", Platform::Unix).kind(),
        &Kind::Invalid(Problem::Empty)
    );
}

#[test]
fn the_user_is_told_and_never_the_password() {
    for (text, user, password) in [
        ("ssh://git@h.invalid/r", Some("git"), false),
        ("ssh://h.invalid/r", None, false),
        ("ssh://@h.invalid/r", None, false),
        ("ssh://u:marker@h.invalid/r", Some("u"), true),
        ("ssh://u:a@marker@h.invalid/r", Some("u"), true),
        ("ssh://u:mark%65r@h.invalid/r", Some("u"), true),
        ("ssh://:marker@h.invalid/r", None, true),
        ("ssh://a%20b@[::1]:22/r", Some("a b"), false),
        ("git@h.invalid:r", Some("git"), false),
        ("h.invalid:r@x", None, false),
        ("DOMAIN\\me@h.invalid:r", Some("DOMAIN\\me"), false),
        ("me@[h.invalid:22]:r", Some("me"), false),
        ("[me@h.invalid]:r", Some("me"), false),
        ("[u:marker@h.invalid]:r", Some("u"), true),
        ("[u:marker@h.invalid:22]:r", Some("u"), true),
        ("[:marker@h.invalid]:r", None, true),
        ("[u:marker@h.invalid:x]:r", None, true),
        ("ssh://u:marker@h.invalid:x/r", None, true),
        ("https://u:marker@h.invalid/r", Some("u"), true),
        ("https://u:mark%65r@h.invalid/r", Some("u"), true),
        ("http://:marker@[::1]:80/r", None, true),
        ("https://h.invalid/r", None, false),
        ("/a/u@h", None, false),
    ] {
        let address = parse(text, Platform::Unix);
        assert_eq!(address.user(), user, "{text}");
        assert_eq!(address.has_password(), password, "{text}");
        let usable = password && address.host().is_some();
        let expected = if text.contains("a@") {
            "a@marker"
        } else {
            "marker"
        };
        let expected = usable.then_some(expected);
        assert_eq!(address.password(), expected, "{text}");
        let shown = format!("{address:?} {} {:?}", address.path(), address.host());
        assert!(!shown.contains("marker"), "{text}: {shown}");
    }
}

/// As 1.0.22 has it: what is escaped is no delimiter.
#[test]
fn an_escaped_delimiter_is_a_part_of_the_user_name_or_password() {
    for (text, user, password) in [
        ("ssh://me:p%2Fw@h.invalid/r", "me", Some("p/w")),
        ("ssh://me:p%40:w@h.invalid/r", "me", Some("p@:w")),
        ("ssh://m%3Ae:pw@h.invalid/r", "m:e", Some("pw")),
        ("ssh://m%3Ae@h.invalid/r", "m:e", None),
        ("ssh://a%40b%2Fc:%5B@[::1]:22/r", "a@b/c", Some("[")),
        ("ssh://[m%3Ae:p%2Fw@h.invalid:22]:/r", "m:e", Some("p/w")),
        ("https://m%3Ae:p%2Fw%3A@h.invalid/r", "m:e", Some("p/w:")),
        ("https://token@h.invalid/r", "token", None),
        // It is told that there is a password.
        ("https://token:@h.invalid/r", "token", None),
        // This form has no escapes.
        ("[me:p%2Fw@h.invalid]:r", "me", Some("p%2Fw")),
    ] {
        let address = parse(text, Platform::Unix);
        assert_eq!(address.user(), Some(user), "{text}");
        assert_eq!(address.password(), password, "{text}");
    }
}

#[test]
fn an_address_that_cannot_be_used_still_tells_that_it_is_for_ssh() {
    for (text, ssh) in [
        ("ssh://h.invalid/r", true),
        ("me@h.invalid:r", true),
        ("ssh://-x@h.invalid/r", true),
        ("git+ssh://h.invalid/%ff", true),
        ("ssh:///r", true),
        ("[::1:r", true),
        ("-x:r", true),
        ("git://-x@h.invalid/r", false),
        ("https://h.invalid:x/r", false),
        ("ftp://h.invalid/r", false),
        ("/a/b", false),
        ("", false),
    ] {
        let address = parse(text, Platform::Unix);
        assert_eq!(address.over_ssh(), ssh, "{text}");
        let usable = matches!(address.kind(), Kind::Ssh | Kind::Scp);
        let invalid = matches!(address.kind(), Kind::Invalid(_));
        assert_eq!(usable || invalid && ssh, ssh, "{text}");
    }
}
