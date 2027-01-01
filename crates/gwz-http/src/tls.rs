//! Which servers are trusted, and why one is not.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::thread::{self, JoinHandle};

use gwz_connect::{Failure, FailureKind};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{AlertDescription, CertificateError, ClientConfig, Error, RootCertStore};

use crate::Settings;

cfg_if::cfg_if! {
    if #[cfg(any(windows, target_os = "macos"))] {
        mod once;
        mod system;
        use system::verifier;
    } else {
        mod der;
        mod openssl;
        use openssl::verifier;
    }
}

/// What to trust. It is read at the first connection that needs it, and no more once that
/// has succeeded.
pub(crate) struct Trust {
    /// The files that the user named, each with the variable that names it.
    files: Vec<(&'static str, PathBuf)>,
    /// The folders that the user named.
    folders: Option<std::ffi::OsString>,
    config: Mutex<Option<Arc<ClientConfig>>>,
    /// What [`Trust::get_ready`] does was begun.
    begun: Once,
    random: Mutex<Option<JoinHandle<()>>>,
}

impl Trust {
    pub(crate) fn new(settings: &Settings) -> Self {
        let files = [
            ("GIT_SSL_CAINFO", &settings.git_ssl_cainfo),
            ("SSL_CERT_FILE", &settings.ssl_cert_file),
        ];
        let named = files.map(|(name, file)| file.clone().map(|file| (name, file)));
        Self {
            files: named.into_iter().flatten().collect(),
            folders: settings.ssl_cert_dir.clone(),
            config: Mutex::default(),
            begun: Once::new(),
            random: Mutex::default(),
        }
    }

    /// Begins, once, what takes long and needs no connection: the crypto library's first
    /// random number, for which it measures the processor for 20 to 60 ms, and reading
    /// the certificates. Whoever needs them waits, or does it if no thread could begin.
    pub(crate) fn get_ready(self: &Arc<Self>) {
        self.begun.call_once(|| {
            let named = |name: &str| thread::Builder::new().name(name.into());
            let random = named("gwz-http-random").spawn(|| {
                let _ = ::aws_lc_rs::rand::fill(&mut [0]);
            });
            *self.random() = random.ok();
            let trust = Arc::clone(self);
            drop(named("gwz-http-trust").spawn(move || drop(trust.config())));
        });
    }

    fn random(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.random.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no thread gets the crypto library ready.
    pub(crate) fn settle(&self) {
        let random = self.random().take();
        if let Some(random) = random {
            let _ = random.join();
        }
    }

    pub(crate) fn config(&self) -> Result<Arc<ClientConfig>, Failure> {
        let mut config = self.config.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(config) = &*config {
            return Ok(Arc::clone(config));
        }
        let built = self.build();
        let built = built.map_err(|(kind, text)| Failure::new(kind, text))?;
        Ok(Arc::clone(config.insert(built)))
    }

    fn build(&self) -> Result<Arc<ClientConfig>, (FailureKind, String)> {
        let mut provider = aws_lc_rs::default_provider();
        // The library's own order has P-384 before X25519 and so sends no key for the
        // latter. Most servers take it, GitHub's too, and would have to ask for one.
        provider.kx_groups = vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ];
        let provider = Arc::new(provider);
        let verifier = verifier(self, Arc::clone(&provider))?;
        let builder = ClientConfig::builder_with_provider(provider);
        let builder = builder.with_safe_default_protocol_versions();
        let builder = builder.map_err(|_| unusable())?.dangerous();
        let builder = builder.with_custom_certificate_verifier(verifier);
        Ok(Arc::new(builder.with_no_client_auth()))
    }

    /// The certificates of the files that the user named.
    fn named(&self) -> Result<Vec<CertificateDer<'static>>, (FailureKind, String)> {
        let mut found = Vec::new();
        for (variable, file) in &self.files {
            found.extend(read(file).ok_or_else(|| {
                let text = format!("the certificate file that {variable} names cannot be read");
                (FailureKind::BadSetting, text)
            })?);
        }
        Ok(found)
    }
}

/// The certificates in `file`, if it can be read and holds any. An entry that is none
/// is passed over, as OpenSSL does.
fn read(file: &Path) -> Option<Vec<CertificateDer<'static>>> {
    let found = CertificateDer::pem_file_iter(file).ok()?;
    let is_one = |certificate: &CertificateDer<'static>| {
        RootCertStore::empty().add(certificate.clone()).is_ok()
    };
    let found: Vec<_> = found.filter_map(Result::ok).filter(is_one).collect();
    (!found.is_empty()).then_some(found)
}

fn unusable() -> (FailureKind, String) {
    let text = "the system's trusted certificates cannot be used".to_owned();
    (FailureKind::ServerIdentity, text)
}

/// Why the encryption could not be agreed on.
pub(crate) fn failed(error: io::Error) -> Failure {
    let cause = error.get_ref().and_then(|cause| cause.downcast_ref());
    let (kind, text) = match cause {
        Some(Error::InvalidCertificate(why)) => (FailureKind::ServerIdentity, refused(why)),
        Some(
            Error::PeerIncompatible(_)
            | Error::AlertReceived(
                AlertDescription::HandshakeFailure
                | AlertDescription::ProtocolVersion
                | AlertDescription::InsufficientSecurity,
            ),
        ) => (
            FailureKind::Protocol,
            "the server's encryption is too old (gwz needs TLS 1.2 with modern ciphers, or \
             TLS 1.3)",
        ),
        Some(_) => (
            FailureKind::Protocol,
            "no encrypted connection could be agreed on with the server",
        ),
        None => (
            FailureKind::ConnectionLost,
            "the connection was lost while the encryption was agreed on",
        ),
    };
    Failure::new(kind, text).with_source(error)
}

/// Which of the three things is wrong with a certificate.
fn refused(why: &CertificateError) -> &'static str {
    use CertificateError as Why;
    match why {
        Why::NotValidForNameContext { presented, .. } if presented.is_empty() => {
            "the server's certificate names no host where it counts: it has to be made again, \
             with the host in subjectAltName"
        }
        Why::NotValidForName | Why::NotValidForNameContext { .. } => {
            "the server's certificate is not for this host name"
        }
        Why::Expired
        | Why::ExpiredContext { .. }
        | Why::NotValidYet
        | Why::NotValidYetContext { .. } => OUT_OF_DATE,
        // macOS has these two only by number: errSecCertificateExpired and NotValidYet.
        Why::Other(other)
            if ["-67818", "-67819"]
                .iter()
                // The words end with it; the certificate's name may be among them.
                .any(|number| other.to_string().ends_with(&format!(": {number}"))) =>
        {
            OUT_OF_DATE
        }
        _ => "the server's certificate is not trusted",
    }
}

const OUT_OF_DATE: &str = "the server's certificate is out of date, or not valid yet";
