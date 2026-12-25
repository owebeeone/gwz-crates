use std::env;
use std::path::PathBuf;
use std::time::Duration;

use gwz_credentials::AgentPlace;

use crate::{Limits, Settings};

impl Settings {
    /// What every GWZ program uses. The home folder and the place of the agent come
    /// from the environment, helpers are those of the `git` on the path, and a server
    /// may be silent for `silence`, or for ever.
    ///
    /// `None` if no home folder is known. Then no server can be trusted.
    pub fn from_environment(silence: Option<Duration>) -> Option<Self> {
        Some(Self {
            home: home()?,
            agent: AgentPlace::Usual(set("SSH_AUTH_SOCK")),
            git: Some("git".into()),
            limits: Limits {
                silence,
                ..Limits::default()
            },
        })
    }
}

fn set(name: &str) -> Option<PathBuf> {
    let value = env::var_os(name).map(PathBuf::from);
    value.filter(|value| !value.as_os_str().is_empty())
}

/// The folder where libgit2, and so every release up to 1.0.23, looked for
/// `known_hosts`; without `HOME` it knew none on Unix.
fn home() -> Option<PathBuf> {
    cfg_if::cfg_if! {
        if #[cfg(windows)] {
            let share = set("HOMEDRIVE").zip(set("HOMEPATH")).map(|(drive, path)| {
                let mut folder = drive.into_os_string();
                folder.push(path);
                PathBuf::from(folder)
            });
            let named = [set("HOME"), share].into_iter().flatten().find(|folder| folder.is_dir());
        } else {
            let named = set("HOME");
        }
    }
    let usual = || env::home_dir().filter(|home| !home.as_os_str().is_empty());
    named.or_else(usual)
}
