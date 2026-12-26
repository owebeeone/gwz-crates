//! Pageant on Windows, with a window like its own that a script makes. No other
//! test may run beside this one: whatever looks for the usual agent finds that
//! window. A test program of its own sees to that.

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        mod stand_in;

        use std::path::PathBuf;
        use std::sync::atomic::Ordering;
        use std::time::{Duration, Instant};

        use gwz_connect::{CallContext, Cancel};
        use gwz_credentials::{AgentError, AgentPlace, Identities, IdentitiesError};
        use gwz_process::Program;
        use pageant::wmmessage::is_pageant_running;
        use russh::Signer;
        use russh::keys::HashAlg;
        use russh::keys::signature::Verifier;
        use russh::keys::ssh_key::Signature;
        use stand_in::{Mood, StandIn, key, made, start};

        /// The window, which goes with this.
        struct Window(Cancel, Option<std::thread::JoinHandle<()>>);

        impl Window {
            fn new(agent: &StandIn) -> Self {
                let place = agent.place.to_str().unwrap();
                let pipe = place.rsplit('\\').next().unwrap().to_owned();
                let cancel = Cancel::new();
                let deadline = Instant::now() + Duration::from_secs(60);
                let call = CallContext::new(cancel.clone(), Some(deadline));
                let thread = std::thread::spawn(move || {
                    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/programs/pageant.ps1");
                    let window = Program::new("powershell")
                        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, &pipe]);
                    // It ends only when it cannot make the window.
                    if let Ok(ended) = window.run(&call, 1 << 16) {
                        println!("{}", String::from_utf8_lossy(&ended.stderr));
                    }
                });
                while !is_pageant_running() {
                    assert!(!thread.is_finished() && Instant::now() < deadline, "no window");
                    std::thread::sleep(Duration::from_millis(20));
                }
                Self(cancel, Some(thread))
            }
        }

        impl Drop for Window {
            fn drop(&mut self) {
                self.0.cancel();
                let _ = self.1.take().unwrap().join();
            }
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_pageant_that_runs_comes_first_and_cannot_hold_the_caller() {
            if is_pageant_running() {
                println!("not run: a Pageant of the user's runs here");
                return;
            }
            // As Git Bash sets it, which is refused where no Pageant runs.
            let usual = AgentPlace::Usual(Some(PathBuf::from("/tmp/ssh-abc/agent.1")));
            let error = Identities::find(None, &usual).await.unwrap_err();
            assert!(matches!(error, IdentitiesError::Agent(AgentError::NoPipe)), "{error:?}");

            let folder = std::env::temp_dir().join(format!("gwz-pageant-{}", std::process::id()));
            std::fs::create_dir_all(&folder).unwrap();
            let rsa = made(&folder, "rsa", "rsa", "2048");
            let ecdsa = made(&folder, "ecdsa", "ecdsa", "256");
            let held = vec![key(1), key(2), rsa.clone(), ecdsa.clone()];
            let agent = start(&folder.join("signs"), held, Mood::Signs);
            let set = AgentPlace::Usual(Some(agent.place.clone()));
            let found = Identities::find(None, &set).await.unwrap();
            assert_eq!(found.offers().len(), 4);
            let window = tokio::task::block_in_place(|| Window::new(&agent));
            let mut found = Identities::find(None, &usual).await.unwrap();
            assert_eq!(found.offers().len(), 4);
            for (number, mine, hash, algorithm) in [
                (1, key(2), None, "ssh-ed25519"),
                (2, rsa, Some(HashAlg::Sha512), "rsa-sha2-512"),
                (3, ecdsa, None, "ecdsa-sha2-nistp256"),
            ] {
                let offer = found.offers()[number].offer().clone();
                let signed = found.auth_sign(&offer, hash, b"data".to_vec()).await.unwrap();
                // What is signed, then the length of the signature and the signature.
                assert!(signed.starts_with(b"data"), "{algorithm}");
                let signature = Signature::try_from(&signed[8..]).unwrap();
                assert_eq!(signature.algorithm().as_str(), algorithm);
                mine.public_key().key_data().verify(b"data", &signature).unwrap();
            }
            assert_eq!(agent.asked.load(Ordering::SeqCst), 5);
            tokio::task::block_in_place(|| drop(window));

            let agent = start(&folder.join("silent"), vec![key(1)], Mood::Silent);
            let window = tokio::task::block_in_place(|| Window::new(&agent));
            let started = Instant::now();
            let limit = Duration::from_millis(100);
            let asked = tokio::time::timeout(limit, Identities::find(None, &usual)).await;
            assert!(asked.is_err(), "it answered");
            // This would not come back either if the window held this thread.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let spent = started.elapsed();
            assert!(spent < Duration::from_millis(300), "{spent:?}");
            tokio::task::block_in_place(|| drop(window));
        }
    }
}
