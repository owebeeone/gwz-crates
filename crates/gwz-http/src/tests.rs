use gwz_connect::Choice;
use gwz_git_url::{Platform, parse};

use crate::{Http, Settings};

#[test]
fn a_host_is_named_with_its_port_only_when_that_is_not_the_usual_one() {
    let http = Http::new(Settings::from_environment(None, "test"));
    for (address, authority) in [
        ("http://h/r", "h"),
        ("http://h:80/r", "h"),
        ("https://h:443/r", "h"),
        ("http://h:443/r", "h:443"),
        ("https://h:80/r", "h:80"),
        ("https://[::1]/r", "[::1]"),
        ("https://[::1]:8/r", "[::1]:8"),
    ] {
        let target = http.target(&parse(address, Platform::Unix), &Choice::default());
        assert_eq!(target.unwrap().authority, authority, "{address}");
    }
}
