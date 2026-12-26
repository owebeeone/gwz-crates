use std::env;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use gwz_connect::Proxy;

use crate::{Git, Limits, Settings};

/// The proxies that the program's environment and the system name, as Git reads them.
/// Those that Git's configuration names are in [`Choice`](gwz_connect::Choice). Each
/// one of the environment stands with the name of its variable. `Debug` shows nothing
/// of them.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Proxies {
    /// For `https://` addresses: `https_proxy` or `HTTPS_PROXY`.
    pub https: Option<(&'static str, Proxy)>,
    /// For `http://` addresses: `http_proxy`, in lower case only, but on Windows.
    pub http: Option<(&'static str, Proxy)>,
    /// For both, if the one of the address is not set: `all_proxy` or `ALL_PROXY`.
    pub all: Option<(&'static str, Proxy)>,
    /// The hosts that are reached without a proxy: `no_proxy` or `NO_PROXY`.
    pub no_proxy: Option<String>,
    /// The machine proxy of Windows, used if nothing else names one: the text that
    /// names the proxies and the text of the hosts that go without.
    pub machine: Option<(String, String)>,
}

impl fmt::Debug for Proxies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Proxies(..)")
    }
}

impl Settings {
    /// What every GWZ program uses: the certificates that `GIT_SSL_CAINFO`,
    /// `SSL_CERT_FILE` and `SSL_CERT_DIR` name, the proxies of the environment and of
    /// Windows, and a server that may be silent for `silence`, or for ever. `version`
    /// is that of the program.
    pub fn from_environment(silence: Option<Duration>, version: &str) -> Self {
        // Windows takes a variable's name in any case, and so does Git there.
        let mut settings = Self::from_variables(silence, version, |name| env::var_os(name));
        settings.proxies.machine = gwz_winauth::machine_proxy();
        settings
    }

    pub(crate) fn from_variables(
        silence: Option<Duration>,
        version: &str,
        read: impl Fn(&str) -> Option<OsString>,
    ) -> Self {
        let set = |name: &str| read(name).filter(|value| !value.is_empty());
        // One that is not text stays one that cannot be used, and is not passed over.
        let text = |name: &&'static str| {
            set(name).map(|value| (*name, value.to_string_lossy().into_owned()))
        };
        let first = |names: &[&'static str]| names.iter().find_map(text);
        let proxy = |names| first(names).map(|(name, value)| (name, Proxy(value)));
        Self {
            version: version.to_owned(),
            git_ssl_cainfo: set("GIT_SSL_CAINFO").map(PathBuf::from),
            ssl_cert_file: set("SSL_CERT_FILE").map(PathBuf::from),
            ssl_cert_dir: set("SSL_CERT_DIR"),
            proxies: Proxies {
                https: proxy(&["https_proxy", "HTTPS_PROXY"]),
                http: proxy(&["http_proxy"]),
                all: proxy(&["all_proxy", "ALL_PROXY"]),
                no_proxy: first(&["no_proxy", "NO_PROXY"]).map(|(_, value)| value),
                machine: None,
            },
            limits: Limits {
                silence,
                ..Limits::default()
            },
            git: Git::default(),
        }
    }
}
