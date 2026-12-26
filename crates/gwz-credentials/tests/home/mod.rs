//! A home directory of its own for `git`, and the helper that the tests
//! configure in it.

// Each of the tests that share it needs a part of it.
#![allow(dead_code)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel};
use gwz_credentials::{Answer, HelperError, fill};
use gwz_process::Program;

/// A home directory of its own, removed at the end.
pub struct Home {
    pub path: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The helper program, beside this test program.
pub fn actor() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.push("examples");
    path.push(format!("credential-actor{}", std::env::consts::EXE_SUFFIX));
    path
}

pub fn slashed(path: &std::path::Path) -> String {
    path.to_str().unwrap().replace('\\', "/")
}

impl Home {
    pub fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("gwz-credentials-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("bin")).unwrap();
        Self { path }
    }

    pub fn log_path(&self) -> String {
        slashed(&self.path.join("log"))
    }

    /// A `helper =` value that runs the actor as a shell command.
    pub fn helper(&self, mode: &str) -> String {
        format!(
            "\"!'{}' '{}' '{mode}'\"",
            slashed(&actor()),
            self.log_path()
        )
    }

    /// Writes `[credential]` with the given helpers, then `more`.
    pub fn config(&self, helpers: &[String], more: &str) {
        let mut text = String::from("[credential]\n");
        for helper in helpers {
            text.push_str(&format!("\thelper = {helper}\n"));
        }
        text.push_str(more);
        std::fs::write(self.path.join(".gitconfig"), text).unwrap();
    }

    pub fn git(&self) -> Program {
        let mut path = vec![self.path.join("bin")];
        path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
        Program::new("git")
            .env("HOME", &self.path)
            .env("USERPROFILE", &self.path)
            .env("XDG_CONFIG_HOME", &self.path)
            .env("GIT_CONFIG_GLOBAL", self.path.join(".gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_COUNT", "0")
            .env("PATH", std::env::join_paths(path).unwrap())
    }

    pub fn fill(&self, address: &str, username: Option<&str>) -> Result<Answer, HelperError> {
        fill(&within(60), self.git(), address, username)
    }

    /// What the helpers were asked, one line each.
    pub fn asked(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.path.join("log")).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }
}

pub fn within(seconds: u64) -> CallContext {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    CallContext::new(Cancel::new(), Some(deadline))
}
