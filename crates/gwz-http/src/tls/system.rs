//! macOS and Windows: the system checks, and a file that the user names adds to it.

use std::sync::Arc;

use gwz_connect::FailureKind;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls_platform_verifier::Verifier;

use super::once::AskedOnce;
use super::{Trust, unusable};

pub(super) fn verifier(
    trust: &Trust,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, (FailureKind, String)> {
    // The system has no folders of certificates to add to.
    let _ = &trust.folders;
    let verifier = Verifier::new_with_extra_roots(trust.named()?, provider);
    let verifier = verifier.map_err(|_| match &*trust.files {
        [] => unusable(),
        files => {
            let names: Vec<_> = files.iter().map(|(variable, _)| *variable).collect();
            let names = names.join(" or ");
            let text =
                format!("the system does not take a certificate of the file that {names} names");
            (FailureKind::BadSetting, text)
        }
    })?;
    Ok(Arc::new(AskedOnce::new(verifier)))
}
