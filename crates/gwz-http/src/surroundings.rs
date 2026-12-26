use std::env;
use std::path::PathBuf;
use std::time::Duration;

use gwz_proxy::Proxies;

use crate::{Git, Limits, Settings};

impl Settings {
    /// What every GWZ program uses: the certificates that `GIT_SSL_CAINFO`,
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` name, the proxies of the environment and of
    /// Windows, and a server that may be silent for `silence`, or for ever. `version`
    /// is that of the program.
    pub fn from_environment(silence: Option<Duration>, version: &str) -> Self {
        let set = |name: &str| env::var_os(name).filter(|value| !value.is_empty());
        Self {
            version: version.to_owned(),
            git_ssl_cainfo: set("GIT_SSL_CAINFO").map(PathBuf::from),
            ssl_cert_file: set("SSL_CERT_FILE").map(PathBuf::from),
            ssl_cert_dir: set("SSL_CERT_DIR"),
            proxies: Proxies::from_environment(),
            limits: Limits {
                silence,
                ..Limits::default()
            },
            git: Git::default(),
        }
    }
}
