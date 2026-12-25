use super::*;

/// What a helper is asked about a server whose host is `host`.
fn asked(host: &str, port: u16) -> Option<String> {
    asking(&Key {
        scheme: "ssh",
        user: Some("me".to_owned()),
        host: host.to_owned(),
        port,
        identity: String::new(),
    })
}

/// A helper ends the host where Git does. What stands before that sign is not the server
/// that would get the password.
#[test]
fn no_helper_is_asked_about_a_host_that_could_be_read_as_another_one() {
    for host in [
        "github.com?.evil.test",
        "github.com#.evil.test",
        "github.com/.evil.test",
        "github.com\\.evil.test",
        "github.com%2f.evil.test",
        "github.com@evil.test",
        "github.com .evil.test",
        "github.com\n.evil.test",
        "github.com:1:2.evil.test",
        "\u{ff47}ithub.com",
        "",
    ] {
        assert_eq!(asked(host, PORT), None, "{host:?}");
        assert_eq!(asked(host, 2222), None, "{host:?}");
    }
    for (host, port, address) in [
        ("example.com", PORT, "ssh://example.com"),
        ("example.com", 2222, "ssh://example.com:2222"),
        ("::1", PORT, "ssh://[::1]"),
        ("::1", 2222, "ssh://[::1]:2222"),
        // As it is written.
        ("010.0.0.1", PORT, "ssh://010.0.0.1"),
        ("b\u{fc}cher.example", PORT, "ssh://b\u{fc}cher.example"),
    ] {
        assert_eq!(asked(host, port).as_deref(), Some(address));
    }
}
