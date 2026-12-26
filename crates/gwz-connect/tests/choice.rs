//! What a caller settles about a remote.

use std::sync::Arc;

use gwz_connect::{
    CallContext, Cancel, Choice, Connector, Exchange, Failure, FailureKind, Proxy, Redirects,
    Service, Several, Shape,
};
use gwz_git_url::{Address, Kind, Platform, parse};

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

/// Serves the addresses of one kind, and fails by its name.
struct Only(Kind, &'static str);

impl Connector for Only {
    fn shape(&self, address: &Address) -> Option<Shape> {
        (*address.kind() == self.0).then_some(Shape::Requests)
    }

    fn open(
        &self,
        _: &CallContext,
        _: &Address,
        _: Service,
        _: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        Err(Failure::new(FailureKind::Unreachable, self.1))
    }
}

#[test]
fn of_several_connectors_the_first_that_serves_an_address_is_used() {
    let several = Several(vec![
        Arc::new(Only(Kind::Https, "first")),
        Arc::new(Only(Kind::Ssh, "second")),
        Arc::new(Only(Kind::Ssh, "third")),
    ]);
    for (text, served, expected) in [
        ("https://h.invalid/r", true, "first"),
        ("ssh://h.invalid/r", true, "second"),
        (
            "http://h.invalid/r",
            false,
            "nothing here serves the address",
        ),
    ] {
        let address = parse(text, Platform::Unix);
        assert_eq!(several.shape(&address).is_some(), served, "{text}");
        let context = CallContext::new(Cancel::new(), None);
        let opened = several.open(
            &context,
            &address,
            Service::UploadPackList,
            &Choice::default(),
        );
        let failure = opened.err().unwrap();
        assert_eq!(failure.to_string(), expected, "{text}");
    }
}
