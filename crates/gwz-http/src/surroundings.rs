use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::{Git, Limits, Settings};

impl Settings {
    /// What every GWZ program uses: the certificates that `GIT_SSL_CAINFO`,
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` name, and a server that may be silent for
    /// `silence`, or for ever. `version` is that of the program.
    pub fn from_environment(silence: Option<Duration>, version: &str) -> Self {
        Self {
            version: version.to_owned(),
            git_ssl_cainfo: set("GIT_SSL_CAINFO").map(PathBuf::from),
            ssl_cert_file: set("SSL_CERT_FILE").map(PathBuf::from),
            ssl_cert_dir: set("SSL_CERT_DIR"),
            limits: Limits {
                silence,
                ..Limits::default()
            },
            git: Git::default(),
        }
    }
}

fn set(name: &str) -> Option<OsString> {
    env::var_os(name).filter(|value| !value.is_empty())
}
