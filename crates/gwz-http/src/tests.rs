use std::num::NonZeroUsize;

use gwz_connect::Proxy;
use gwz_git_url::{Platform, parse};

use crate::Settings;
use crate::exchange::Target;

#[test]
fn a_host_is_named_with_its_port_only_when_that_is_not_the_usual_one() {
    for (address, authority) in [
        ("http://h/r", "h"),
        ("http://h:80/r", "h"),
        ("https://h:443/r", "h"),
        ("http://h:443/r", "h:443"),
        ("https://h:80/r", "h:80"),
        ("https://[::1]/r", "[::1]"),
        ("https://[::1]:8/r", "[::1]:8"),
    ] {
        let address_of = parse(address, Platform::Unix);
        let target = Target::new(&address_of, NonZeroUsize::MAX);
        assert_eq!(target.unwrap().authority, authority, "{address}");
    }
}

/// Where the environment is read: each variable as Git and curl take it.
#[test]
fn the_proxy_variables_are_read_as_git_reads_them() {
    let read = |set: &[(&str, &str)]| {
        let set = set.to_vec();
        Settings::from_variables(None, "test", move |name| {
            let found = set.iter().find(|(variable, _)| *variable == name);
            found.map(|(_, value)| value.into())
        })
        .proxies
    };
    let named = |entry: &Option<(&'static str, Proxy)>| {
        entry.as_ref().map(|(name, proxy)| (*name, proxy.0.clone()))
    };
    let one = |name: &'static str, value: &str| Some((name, value.to_owned()));
    let proxies = read(&[
        ("https_proxy", "a"),
        ("HTTPS_PROXY", "b"),
        ("HTTP_PROXY", "c"),
        ("ALL_PROXY", "d"),
        ("NO_PROXY", "e"),
    ]);
    assert_eq!(named(&proxies.https), one("https_proxy", "a"));
    // In capitals it is not read: a web server's requests can set it.
    assert_eq!(named(&proxies.http), None);
    assert_eq!(named(&proxies.all), one("ALL_PROXY", "d"));
    assert_eq!(proxies.no_proxy.as_deref(), Some("e"));
    // An empty variable is one that is not set.
    let proxies = read(&[
        ("https_proxy", ""),
        ("HTTPS_PROXY", "b"),
        ("http_proxy", "c"),
        ("all_proxy", "d"),
        ("ALL_PROXY", "x"),
        ("no_proxy", ""),
        ("NO_PROXY", "e"),
    ]);
    assert_eq!(named(&proxies.https), one("HTTPS_PROXY", "b"));
    assert_eq!(named(&proxies.http), one("http_proxy", "c"));
    assert_eq!(named(&proxies.all), one("all_proxy", "d"));
    assert_eq!(proxies.no_proxy.as_deref(), Some("e"));
}
