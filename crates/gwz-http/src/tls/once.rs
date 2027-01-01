//! Asking the system once when many connections show the same certificate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct as Signed, Error, SignatureScheme};

/// How long a certificate that the system has found good is not asked about again.
const GOOD: Duration = Duration::from_secs(60);

/// All that the system judges by, but for the time.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Shown {
    host: ServerName<'static>,
    certificates: Vec<Vec<u8>>,
    /// Whether it was revoked, as the server says.
    revocation: Vec<u8>,
}

type Checked = Result<HandshakeSignatureValid, Error>;
type Answer = Arc<OnceLock<(Instant, Result<(), Error>)>>;

/// The system takes 5 to 30 ms for a certificate and sees to one after the other, so 32
/// connections that begin together would wait for the last of 32 equal answers.
///
/// That a server holds the key of its certificate is still checked for each connection.
#[derive(Debug)]
pub(super) struct AskedOnce<V> {
    system: V,
    answers: Mutex<HashMap<Shown, Answer>>,
}

impl<V> AskedOnce<V> {
    pub(super) fn new(system: V) -> Self {
        Self {
            system,
            answers: Mutex::default(),
        }
    }

    /// The answer about `shown`, which may be still to come. A refusal is shared only by
    /// those who wait for it: the user may mend what was wrong.
    fn answer(&self, shown: Shown) -> Answer {
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        answers.retain(|_, answer| match answer.get() {
            Some((since, answer)) => answer.is_ok() && since.elapsed() < GOOD,
            None => true,
        });
        Arc::clone(answers.entry(shown).or_default())
    }
}

impl<V: ServerCertVerifier> ServerCertVerifier for AskedOnce<V> {
    fn verify_server_cert(
        &self,
        server: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        host: &ServerName<'_>,
        revocation: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let certificates = std::iter::once(server).chain(others);
        let answer = self.answer(Shown {
            host: host.to_owned(),
            certificates: certificates.map(|one| one.to_vec()).collect(),
            revocation: revocation.to_vec(),
        });
        let (_, answer) = answer.get_or_init(|| {
            let system = &self.system;
            let good = system.verify_server_cert(server, others, host, revocation, now);
            (Instant::now(), good.map(drop))
        });
        answer.clone().map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, data: &[u8], by: &CertificateDer, signed: &Signed) -> Checked {
        self.system.verify_tls12_signature(data, by, signed)
    }

    fn verify_tls13_signature(&self, data: &[u8], by: &CertificateDer, signed: &Signed) -> Checked {
        self.system.verify_tls13_signature(data, by, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.system.supported_verify_schemes()
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
