//! What the test files share.
#![allow(dead_code, reason = "no test file uses all of it")]

use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel, FailureKind};
use gwz_process::{ProcessError, Program};

/// Far longer than anything here takes, so that only a hang reaches it.
pub const LONG: Duration = Duration::from_secs(25);

/// The test program, which `cargo test` builds as an example.
pub fn actor() -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let folder = me.parent().unwrap().parent().unwrap().join("examples");
    let actor = folder.join(format!("actor{}", std::env::consts::EXE_SUFFIX));
    assert!(
        actor.exists(),
        "build it with `cargo build --example actor`"
    );
    actor
}

pub fn part(args: &[&str]) -> Program {
    Program::new(actor()).args(args)
}

/// A call that ends by itself, so that no test hangs.
pub fn call() -> CallContext {
    CallContext::new(Cancel::new(), Some(Instant::now() + LONG))
}

pub fn kind<T>(result: Result<T, ProcessError>) -> FailureKind {
    match result {
        Err(ProcessError::Stopped(failure)) => failure.kind(),
        Err(error) => panic!("{error}"),
        Ok(_) => panic!("it succeeded"),
    }
}

pub fn eventually(what: &str, mut holds: impl FnMut() -> bool) {
    let end = Instant::now() + LONG;
    while !holds() {
        assert!(Instant::now() < end, "never: {what}");
        sleep(Duration::from_millis(10));
    }
}

/// A folder of its own for one test, removed afterwards.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new(name: &str) -> Self {
        let name = format!("gwz-process-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn text(&self) -> &str {
        self.0.to_str().unwrap()
    }

    pub fn wait_for(&self, file: &str) {
        eventually(file, || self.0.join(file).exists());
    }

    /// Whether the process that holds the lock on `file` is alive.
    pub fn held(&self, file: &str) -> bool {
        let Ok(file) = File::open(self.0.join(file)) else {
            return false;
        };
        match file.try_lock() {
            Ok(()) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => panic!("{error}"),
        }
    }

    pub fn assert_tree_gone(&self) {
        for file in ["child", "grandchild"] {
            self.wait_for(&format!("{file}.ready"));
            eventually("the tree is gone", || !self.held(file));
        }
    }

    /// Ends a `hold` that was left running.
    pub fn stop_grandchild(&self) {
        fs::write(self.0.join("grandchild.stop"), "").unwrap();
        eventually("the grandchild ends", || !self.held("grandchild"));
    }

    pub fn read(&self, file: &str) -> String {
        self.wait_for(file);
        fs::read_to_string(self.0.join(file)).unwrap()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("grandchild.stop"), "");
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What `git -C repo` is told to do. `-a` holds the index lock while the hook runs.
pub const COMMIT: &str = "commit -qam second";

/// A repository `repo` with one commit and a change.
pub struct Repository(PathBuf);

impl Repository {
    fn new(folder: &Folder) -> Self {
        let repository = Self(folder.path().join("repo"));
        fs::create_dir(&repository.0).unwrap();
        repository.git(&["init", "-q"]);
        for setting in [
            ["user.name", "t"],
            ["user.email", "t@invalid"],
            ["commit.gpgSign", "false"],
            ["core.hooksPath", ".git/hooks"],
        ] {
            repository.git(&["config", setting[0], setting[1]]);
        }
        fs::write(repository.0.join("file"), "a").unwrap();
        repository.git(&["add", "file"]);
        repository.git(&["commit", "-qm", "first"]);
        fs::write(repository.0.join("file"), "b").unwrap();
        repository
    }

    /// With a hook that hangs, holding `child`.
    pub fn with_stuck_hook(folder: &Folder) -> Self {
        let [actor, held] = [actor(), folder.path().join("child")]
            .map(|path| path.to_str().unwrap().replace('\\', "/"));
        Self::with_hook(folder, &format!("'{actor}' hold '{held}'"))
    }

    /// With this shell script as a hook that runs before a commit.
    pub fn with_hook(folder: &Folder, script: &str) -> Self {
        let repository = Self::new(folder);
        let hook = repository.0.join(".git/hooks/pre-commit");
        fs::create_dir_all(hook.parent().unwrap()).unwrap();
        fs::write(&hook, format!("#!/bin/sh\n{script}\n")).unwrap();
        cfg_if::cfg_if! {
            if #[cfg(unix)] {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        repository
    }

    /// Signing with a throw-away key whose passphrase is `s3cret`.
    pub fn with_signing_key(folder: &Folder) -> Self {
        let repository = Self::new(folder);
        let key = folder.path().join("key");
        let mut keygen = Command::new("ssh-keygen");
        keygen
            .args(["-q", "-t", "ed25519", "-N", "s3cret", "-f"])
            .arg(&key);
        assert!(keygen.status().unwrap().success());
        repository.git(&["config", "commit.gpgSign", "true"]);
        repository.git(&["config", "gpg.format", "ssh"]);
        repository.git(&["config", "user.signingKey", key.to_str().unwrap()]);
        repository
    }

    /// Signing with a batch file in which the actor plays `part`.
    pub fn with_batch_signer(folder: &Folder, part: &str) -> Self {
        let repository = Self::new(folder);
        let signer = folder.path().join("signer.cmd");
        fs::write(&signer, format!("@\"{}\" {part}\r\n", actor().display())).unwrap();
        let signer = signer.to_str().unwrap().replace('\\', "/");
        repository.git(&["config", "commit.gpgSign", "true"]);
        repository.git(&["config", "gpg.program", &signer]);
        repository
    }

    pub fn assert_signed(&self) {
        let commit = self.git(&["cat-file", "commit", "HEAD"]);
        assert!(
            commit.contains("gpgsig") && commit.contains("second"),
            "{commit}"
        );
    }

    fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    pub fn is_locked(&self) -> bool {
        self.0.join(".git/index.lock").exists()
    }

    pub fn assert_untouched(&self) {
        assert!(!self.is_locked());
        assert_eq!(self.git(&["log", "--format=%s"]).trim(), "first");
    }
}
