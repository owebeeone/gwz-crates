//! Elsewhere: what the user names, beside what OpenSSL trusts by default.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gwz_connect::FailureKind;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, verify_server_name};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, Der, ServerName, TrustAnchor, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, DigitallySignedStruct as Signed, Error, RootCertStore, SignatureScheme,
};

use super::{Trust, der, read};

/// Where OpenSSL keeps certificates, by distribution.
const HOMES: [&str; 3] = ["usr/lib/ssl", "etc/pki/tls", "etc/ssl"];

/// Where systems keep all of them in one file that OpenSSL itself does not look for.
const BUNDLES: [&str; 5] = [
    "etc/ssl/certs/ca-certificates.crt",
    "etc/pki/tls/certs/ca-bundle.crt",
    "etc/ssl/certs/ca-bundle.crt",
    "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "etc/ssl/ca-bundle.pem",
];

pub(super) fn verifier(
    trust: &Trust,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, (FailureKind, String)> {
    let mut named = trust.named()?;
    for folder in trust.folders.iter().flat_map(std::env::split_paths) {
        named.extend(hashed(&folder));
    }
    let mut found = system(trust, Path::new("/"));
    found.extend(named.iter().cloned());
    let none = found.is_empty();
    let mut roots = RootCertStore::empty();
    // webpki does not ask of a root whether it is an authority's.
    roots.add_parsable_certificates(found.into_iter().filter(|one| der::authority(one)));
    if roots.is_empty() && !none {
        // The check is made only with a root, and this one vouches for nobody.
        roots.roots.push(TrustAnchor {
            subject: Der::from_slice(&[]),
            subject_public_key_info: Der::from_slice(&[]),
            name_constraints: None,
        });
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build();
    let inner = inner.map_err(|_| {
        let text = "no trusted certificate was found; SSL_CERT_FILE can name a file that holds \
                    those of the system"
            .to_owned();
        (FailureKind::ServerIdentity, text)
    })?;
    Ok(Arc::new(Named { inner, named }))
}

/// The system's certificates below `root`, but for those that a setting stands for.
fn system(trust: &Trust, root: &Path) -> Vec<CertificateDer<'static>> {
    if trust.folders.is_some() {
        return Vec::new();
    }
    let mut homes = HOMES.iter().map(|home| root.join(home));
    let home = homes.find(|home| home.is_dir());
    let mut found = home
        .as_ref()
        .map_or_else(Vec::new, |home| hashed(&home.join("certs")));
    let mut names = trust.files.iter().map(|(variable, _)| *variable);
    if !names.any(|variable| variable == "SSL_CERT_FILE") {
        found.extend(
            home.and_then(|home| read(&home.join("cert.pem")))
                .unwrap_or_default(),
        );
        if found.is_empty() {
            let mut bundles = BUNDLES.iter().map(|file| root.join(file));
            found = bundles.find_map(|file| read(&file)).unwrap_or_default();
        }
    }
    found
}

/// The certificates of `folder` that OpenSSL would find: those under a hashed name,
/// eight hexadecimal digits, a dot and a number.
fn hashed(folder: &Path) -> Vec<CertificateDer<'static>> {
    let found = fs::read_dir(folder).into_iter().flatten().flatten();
    let usable = |path: &PathBuf| {
        let name = path.file_name().and_then(|name| name.to_str());
        name.and_then(|name| name.split_once('.'))
            .is_some_and(|(hash, number)| {
                hash.len() == 8
                    && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && number.parse::<u8>().is_ok()
            })
    };
    let files = found.map(|entry| entry.path()).filter(usable);
    files.filter_map(|path| read(&path)).flatten().collect()
}

type Checked = Result<HandshakeSignatureValid, Error>;

/// rustls' own check, but that a server's certificate which the user named need not be
/// vouched for. A certificate made with OpenSSL's defaults says that it is an
/// authority's, and is refused for that when a server shows it as its own.
#[derive(Debug)]
struct Named {
    inner: Arc<WebPkiServerVerifier>,
    named: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for Named {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let inner = &self.inner;
        match inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            // The dates are checked before anything that these stand for, and the
            // name after it, so it is done here; so is the purpose, which is not
            // looked at for an authority's.
            Err(Error::InvalidCertificate(
                CertificateError::Other(_) | CertificateError::UnknownIssuer,
            )) if self.named.contains(end_entity) => {
                if !der::for_servers(end_entity) {
                    return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
                }
                let parsed = ParsedCertificate::try_from(end_entity)?;
                verify_server_name(&parsed, server_name)?;
                Ok(ServerCertVerified::assertion())
            }
            checked => checked,
        }
    }

    fn verify_tls12_signature(&self, data: &[u8], by: &CertificateDer, signed: &Signed) -> Checked {
        self.inner.verify_tls12_signature(data, by, signed)
    }

    fn verify_tls13_signature(&self, data: &[u8], by: &CertificateDer, signed: &Signed) -> Checked {
        self.inner.verify_tls13_signature(data, by, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
