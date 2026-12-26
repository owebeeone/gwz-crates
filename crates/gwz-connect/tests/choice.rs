//! What a caller settles about a remote.

use gwz_connect::{Choice, Proxy, Redirects};

#[test]
fn a_choice_does_not_show_its_proxy() {
    let choice = Choice {
        proxy: Some(Proxy("http://u:marker@proxy.test:3128".into())),
        ..Choice::default()
    };
    assert_eq!(choice.redirects, Redirects::Follow);
    let shown = format!("{choice:?}");
    assert!(shown.contains("Proxy(..)"), "{shown}");
    assert!(!shown.contains("marker") && !shown.contains("proxy.test"));
}
