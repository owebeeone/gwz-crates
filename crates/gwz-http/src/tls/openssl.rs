//! Elsewhere: what the user names, and only that; else what OpenSSL trusts by default.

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
const HOMES: [&str; 3] = ["/usr/lib/ssl", "/etc/pki/tls", "/etc/ssl"];

pub(super) fn verifier(
    trust: &Trust,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, (FailureKind, String)> {
    let mut named = trust.named()?;
    for folder in trust.folders.iter().flat_map(std::env::split_paths) {
        named.extend(hashed(&folder));
    }
    let mut found = named.clone();
    let home = HOMES.iter().map(Path::new).find(|home| home.is_dir());
    if let Some(home) = home.filter(|_| trust.file.is_none() && trust.folders.is_none()) {
        found.extend(read(&home.join("cert.pem")).unwrap_or_default());
        found.extend(hashed(&home.join("certs")));
    }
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
        let text = "no trusted certificate was found".to_owned();
        (FailureKind::ServerIdentity, text)
    })?;
    Ok(Arc::new(Named { inner, named }))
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
