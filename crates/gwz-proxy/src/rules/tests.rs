use gwz_connect::Proxy;

use super::{choose, excluded, machine, read};
use crate::Proxies;

#[test]
fn a_setting_is_read_as_curl_reads_it() {
    for (value, expected) in [
        ("h", "http://@h:1080"),
        ("h:8", "http://@h:8"),
        ("http://H:80/path", "http://@h:80"),
        ("https://h", "https://@h:443"),
        ("u:p%40ss@h:8", "http://u@h:8"),
        ("DOMAIN\\u:p@[::1]:8", "http://DOMAIN\\u@::1:8"),
        // Without a password nobody signs in.
        ("u@h:8", "http://@h:8"),
    ] {
        let hop = read("the test", value).map_err(|failure| failure.to_string());
        let hop = hop.unwrap_or_else(|failure| panic!("{value}: {failure}"));
        assert_eq!(hop.identity, expected, "{value}");
        assert_eq!(hop.sign_in.is_some(), !expected.contains("//@"));
    }
}

/// Set and empty means none, also where a later one names a proxy. Measured with Git.
#[test]
fn an_empty_variable_switches_the_proxy_off() {
    let set = |name, value: &str| Some((name, Proxy(value.to_owned())));
    for (https, all, expected) in [
        (set("https_proxy", ""), set("ALL_PROXY", "p:1"), None),
        (None, set("all_proxy", ""), None),
        (None, set("ALL_PROXY", "p:1"), Some("p")),
    ] {
        let proxies = Proxies {
            https,
            all,
            ..Proxies::default()
        };
        let hop = choose(&proxies, None, true, "h.test").unwrap();
        assert_eq!(hop.map(|hop| hop.host).as_deref(), expected);
    }
}

#[test]
fn no_proxy_names_hosts_as_curl_does() {
    for (list, host, expected) in [
        ("corp.test", "git.corp.test", true),
        ("corp.test", "corp.test", true),
        ("corp.test.", "git.corp.test", true),
        ("corp.test", "git.corp.test.", true),
        (".Corp.Test", "git.corp.test", true),
        ("rp.test", "git.corp.test", false),
        ("*.corp.test", "git.corp.test", false),
        ("a.test,corp.test", "corp.test", true),
        ("a.test corp.test", "corp.test", true),
        ("*", "anything", true),
        ("*,a.test", "anything", false),
        ("corp.test:443", "corp.test", false),
        ("", "corp.test", false),
        (".", "corp.test", false),
        ("127.0.0.1", "127.0.0.1", true),
        ("0.1", "10.0.0.1", false),
        ("127.0.0.0/8", "127.1.2.3", true),
        ("127.0.0.0/33", "127.0.0.1", false),
        ("10.0.0.1/0", "10.0.0.2", false),
        ("::1", "::1", true),
        ("[::1]", "::1", false),
        ("fd00::/8", "fd12::1", true),
        ("fd00::/8", "fe80::1", false),
    ] {
        assert_eq!(excluded(list, host), expected, "{list:?} {host}");
    }
}

#[test]
fn the_machine_proxy_is_read_as_netsh_writes_it() {
    let both = "http=a:1;https=b:2";
    for (listed, bypass, secure, host, expected) in [
        ("a:1", "", true, "h.test", Ok(Some("a:1"))),
        (both, "", true, "h.test", Ok(Some("b:2"))),
        (both, "", false, "h.test", Ok(Some("a:1"))),
        ("HTTPS=b:2 ftp=c:3", "", true, "h.test", Ok(Some("b:2"))),
        // None is named for this scheme: WinHTTP goes direct.
        ("http=a:1", "", true, "h.test", Ok(None)),
        ("a:1", "x.test;*.Corp.test", true, "git.corp.test", Ok(None)),
        ("a:1", "*.corp.test", true, "corp.test", Ok(Some("a:1"))),
        ("a:1", "git.*.test", true, "git.corp.test", Ok(None)),
        ("a:1", "127.*", true, "127.0.0.1", Ok(None)),
        ("a:1", "[::1]", true, "::1", Ok(None)),
        ("a:1", "<local>", true, "intranet", Ok(None)),
        ("a:1", "<local>", true, "h.test", Ok(Some("a:1"))),
        ("socks=a:1;gopher=x", "", true, "h.test", Err(())),
        ("socks=a:1", "", true, "h.test", Err(())),
        ("socks=a:1;https=b:2", "", true, "h.test", Ok(Some("b:2"))),
        ("a:1;b:2", "", true, "h.test", Err(())),
        ("https=", "", true, "h.test", Err(())),
        (";", "", true, "h.test", Err(())),
    ] {
        let found = machine(listed, bypass, secure, host).map_err(|failure| {
            assert!(failure.to_string().contains("machine proxy"), "{failure}");
        });
        assert_eq!(found, expected, "{listed:?} {bypass:?} {host}");
    }
}
