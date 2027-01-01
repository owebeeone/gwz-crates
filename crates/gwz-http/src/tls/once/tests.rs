use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use rustls::CertificateError;

use super::*;

/// Takes a moment, counts, and finds good what begins with a 1.
#[derive(Debug, Default)]
struct Counted(AtomicUsize);

impl ServerCertVerifier for Counted {
    fn verify_server_cert(
        &self,
        server: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(300));
        match server.first() {
            Some(1) => Ok(ServerCertVerified::assertion()),
            _ => Err(CertificateError::UnknownIssuer.into()),
        }
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &Signed) -> Checked {
        unreachable!()
    }

    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &Signed) -> Checked {
        unreachable!()
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}

/// Whether the certificates, of which the first is the server's, are good for `host`.
fn good(asked: &AskedOnce<Counted>, shown: &[&[u8]], host: &str, revocation: &[u8]) -> bool {
    let shown: Vec<_> = shown.iter().map(|one| CertificateDer::from(*one)).collect();
    let host = ServerName::try_from(host).unwrap();
    let now = UnixTime::now();
    let answer = asked.verify_server_cert(&shown[0], &shown[1..], &host, revocation, now);
    answer.is_ok()
}

#[test]
fn those_who_begin_together_ask_once_and_all_get_the_answer() {
    for (certificate, expected) in [([1], true), ([2], false)] {
        let asked = AskedOnce::new(Counted::default());
        let together = Barrier::new(8);
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    together.wait();
                    assert_eq!(good(&asked, &[&certificate], "a.example", &[]), expected);
                });
            }
        });
        assert_eq!(asked.system.0.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn only_a_good_answer_is_kept_and_only_for_the_very_same() {
    let asked = AskedOnce::new(Counted::default());
    let mut count = 0;
    let mut asks = |shown: &[&[u8]], host: &str, revocation: &[u8]| {
        good(&asked, shown, host, revocation);
        let before = std::mem::replace(&mut count, asked.system.0.load(Ordering::SeqCst));
        count - before
    };
    assert_eq!(asks(&[&[1]], "a.example", &[]), 1);
    assert_eq!(asks(&[&[1]], "a.example", &[]), 0);
    assert_eq!(asks(&[&[1]], "b.example", &[]), 1, "another host");
    assert_eq!(asks(&[&[1, 0]], "a.example", &[]), 1, "another certificate");
    assert_eq!(asks(&[&[1], &[0]], "a.example", &[]), 1, "another issuer");
    assert_eq!(asks(&[&[1]], "a.example", &[0]), 1, "another word on it");
    for _ in 0..2 {
        assert_eq!(asks(&[&[2]], "a.example", &[]), 1, "a refusal");
    }
}

#[test]
fn a_good_answer_is_asked_for_again_after_a_while() {
    let Some(long_ago) = Instant::now().checked_sub(GOOD) else {
        println!("skipped: this machine has only just started");
        return;
    };
    let asked = AskedOnce::new(Counted::default());
    assert!(good(&asked, &[&[1]], "a.example", &[]));
    for answer in asked.answers.lock().unwrap().values_mut() {
        *answer = Arc::new(OnceLock::from((long_ago, Ok(()))));
    }
    assert!(good(&asked, &[&[1]], "a.example", &[]));
    assert_eq!(asked.system.0.load(Ordering::SeqCst), 2);
}
