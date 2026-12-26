use std::num::NonZeroUsize;

use gwz_git_url::{Platform, parse};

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
