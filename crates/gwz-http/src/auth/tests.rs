use hyper::header::{HeaderMap, HeaderValue, WWW_AUTHENTICATE};

use super::*;

#[test]
fn a_header_is_that_of_basic() {
    for (user, password, header) in [
        (
            "Aladdin",
            "open sesame",
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        ),
        ("", "a", "Basic OmE="),
        ("ab", "c", "Basic YWI6Yw=="),
    ] {
        let token = Token::of_address(Some(user), password);
        assert_eq!(token.header().unwrap().to_str().ok(), Some(header));
        assert_eq!(
            format!("{token:?} {:?}", token.header()),
            "Token(..) Some(Sensitive)"
        );
    }
}

#[test]
fn basic_is_found_among_what_a_server_offers() {
    for (values, offered) in [
        (&["Basic realm=\"x\""][..], true),
        (&["Negotiate", "basic"][..], true),
        (&["Negotiate, BASIC realm=\"x\""][..], true),
        (&["Negotiate", "NTLM"][..], false),
        (&["Digest realm=\"Basic\""][..], false),
        (&[][..], false),
    ] {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(WWW_AUTHENTICATE, HeaderValue::from_static(value));
        }
        assert_eq!(offers_basic(&headers), offered, "{values:?}");
    }
}
