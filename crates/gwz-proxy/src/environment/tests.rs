use gwz_connect::Proxy;

use super::Proxies;

/// Where the environment is read: each variable as Git and curl take it.
#[test]
fn the_proxy_variables_are_read_as_git_reads_them() {
    let read = |set: &[(&str, &str)]| {
        let set = set.to_vec();
        Proxies::from_variables(move |name| {
            let found = set.iter().find(|(variable, _)| *variable == name);
            found.map(|(_, value)| value.into())
        })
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
    // An empty variable switches off what would come after it.
    let proxies = read(&[
        ("https_proxy", ""),
        ("HTTPS_PROXY", "b"),
        ("http_proxy", ""),
        ("all_proxy", ""),
        ("ALL_PROXY", "x"),
        ("no_proxy", ""),
        ("NO_PROXY", "e"),
    ]);
    assert_eq!(named(&proxies.https), one("https_proxy", ""));
    assert_eq!(named(&proxies.http), one("http_proxy", ""));
    assert_eq!(named(&proxies.all), one("all_proxy", ""));
    assert_eq!(proxies.no_proxy.as_deref(), Some(""));
}
