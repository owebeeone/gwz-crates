use std::panic;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use gwz_connect::{CallContext, Cancel, FailureKind};
use gwz_pool::{Key, Opener};

use super::Dial;
use crate::tls::Trust;
use crate::{Limits, Settings};

/// A connector that is gone leaves a look-up that hangs to end by itself, quietly.
#[test]
fn a_look_up_that_ends_after_its_connector_is_gone_says_nothing() {
    let panics = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&panics);
    let before = panic::take_hook();
    panic::set_hook(Box::new(move |panic| {
        if thread::current().name() == Some("gwz-http-connect") {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        before(panic);
    }));
    let settings = Settings {
        version: String::new(),
        git_ssl_cainfo: None,
        ssl_cert_file: None,
        ssl_cert_dir: None,
        proxies: Default::default(),
        limits: Limits::default(),
        git: crate::Git::default(),
    };
    let mut dial = Dial::new(&settings, Arc::new(Trust::new(&settings)));
    dial.look_up = |_, port| {
        thread::sleep(Duration::from_millis(300));
        Ok(vec![([127, 0, 0, 1], port).into()])
    };
    let key = Key {
        scheme: "http",
        user: None,
        host: "slow.test".to_owned(),
        port: 9,
        identity: String::new(),
    };
    let cancel = Cancel::new();
    let context = CallContext::new(cancel.clone(), None);
    thread::scope(|scope| {
        scope.spawn(|| {
            thread::sleep(Duration::from_millis(50));
            cancel.cancel();
        });
        let failure = dial.open(&key, &None, &context).map(drop).unwrap_err();
        assert_eq!(failure.kind(), FailureKind::Cancelled, "{failure}");
    });
    drop(dial);
    thread::sleep(Duration::from_millis(600));
    assert_eq!(panics.load(Ordering::SeqCst), 0);
}
