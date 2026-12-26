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
        (&["Basic realm=\"Zugriff für Entwickler\""][..], true),
        (&["Digest realm=\"für\", basic"][..], true),
        (&["Digest realm=\"für\""][..], false),
        (&[][..], false),
    ] {
        let mut headers = HeaderMap::new();
        for value in values {
            let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
            headers.append(WWW_AUTHENTICATE, value);
        }
        assert_eq!(offers_basic(&headers), offered, "{values:?}");
    }
}

#[test]
fn a_proxy_is_signed_in_to_with_basic() {
    for (user, password, expected) in [
        ("u", "s3cretPW", "Basic dTpzM2NyZXRQVw=="),
        (
            "Aladdin",
            "open sesame",
            "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        ),
        ("u", "", "Basic dTo="),
        ("ab", "cd", "Basic YWI6Y2Q="),
    ] {
        let hop = Hop {
            host: String::new(),
            port: 0,
            secure: false,
            sign_in: Some((user.to_owned(), password.to_owned())),
            source: "",
            identity: String::new(),
        };
        let value = at_proxy(&hop).unwrap();
        assert_eq!(value.to_str().unwrap(), expected);
        assert!(!format!("{value:?}").contains(&expected[6..]));
    }
}
