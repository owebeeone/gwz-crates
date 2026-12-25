//! What an SSH agent gives, and what is said of one that gives nothing.

mod stand_in;

use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use gwz_credentials::{AgentError, AgentPlace, Identities, IdentitiesError};
use russh::Signer;
use russh::keys::ssh_key::Signature;
use russh::keys::{HashAlg, signature::Verifier};
use stand_in::{Mood, key, nowhere, start};

/// A folder that goes with the test. Its name is short, for that of a socket has a limit.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("gwz-agent-{}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir(&folder).unwrap();
        Self(folder)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn sign(agent: &mut Identities, number: u8) -> Result<Vec<u8>, AgentError> {
    let key = key(number).public_key().clone();
    let hash = None::<HashAlg>;
    agent.auth_sign(&key.into(), hash, b"data".to_vec()).await
}

async fn ask(place: impl Into<PathBuf>) -> Result<Identities, AgentError> {
    let found = Identities::find(None, &AgentPlace::Only(place.into())).await;
    found.map_err(only_the_agent)
}

fn only_the_agent(error: IdentitiesError) -> AgentError {
    match error {
        IdentitiesError::Agent(error) => error,
        error => panic!("{error:?}"),
    }
}

#[tokio::test]
async fn it_lists_its_keys_and_signs_with_them() {
    let folder = Folder::new("signs");
    let stand_in = start(&folder.0, vec![key(1), key(2)], Mood::Signs);
    let mut agent = ask(&stand_in.place).await.unwrap();
    let expected = [1, 2].map(|number| key(number).public_key().key_data().clone());
    let offers = agent.offers().iter();
    let found: Vec<_> = offers
        .map(|key| key.offer().public_key().key_data().clone())
        .collect();
    assert_eq!(found, expected);

    // The library hands on the data with the signature behind it, each with its length.
    let signed = sign(&mut agent, 2).await.unwrap();
    let signature = &signed[signed.len() - 83..];
    let signature = Signature::try_from(signature).unwrap();
    found[1].verify(b"data", &signature).unwrap();

    let unknown = sign(&mut agent, 3).await.unwrap_err();
    assert!(matches!(unknown, AgentError::NotSigned), "{unknown:?}");
    assert!(!format!("{agent:?}").contains("data"));
    let asked = stand_in.asked.load(Ordering::SeqCst);
    assert_eq!(asked, 1, "all over one conversation");
}

#[tokio::test]
async fn it_says_what_is_wrong() {
    let folder = Folder::new("wrong");
    let missing = ask(nowhere(&folder.0)).await.unwrap_err();
    assert!(matches!(missing, AgentError::NotReached(_)), "{missing:?}");
    assert!(missing.source().is_some());

    for mood in [Mood::Babbles, Mood::Leaves] {
        let folder = Folder::new(&format!("{mood:?}"));
        let stand_in = start(&folder.0, vec![key(1)], mood);
        let error = ask(&stand_in.place).await.unwrap_err();
        assert!(matches!(error, AgentError::BadAnswer), "{mood:?} {error:?}");
    }
    let folder = Folder::new("refuses");
    let stand_in = start(&folder.0, vec![key(1)], Mood::Refuses);
    let mut agent = ask(&stand_in.place).await.unwrap();
    let error = sign(&mut agent, 1).await.unwrap_err();
    assert!(matches!(error, AgentError::NotSigned), "{error:?}");
    let known = key(1).public_key().to_openssh().unwrap();
    assert!(!format!("{error} {error:?}").contains(&known));
}

#[tokio::test]
async fn only_a_clear_refusal_to_sign_lets_the_next_key_be_tried() {
    for (mood, clear) in [
        (Mood::Refuses, true),
        (Mood::SignsNonsense, false),
        (Mood::LeavesWhenAskedToSign, false),
    ] {
        let folder = Folder::new(&format!("clear-{mood:?}"));
        let stand_in = start(&folder.0, vec![key(1)], mood);
        let mut agent = ask(&stand_in.place).await.unwrap();
        let error = sign(&mut agent, 1).await.unwrap_err();
        assert_eq!(error.is_refusal(), clear, "{mood:?} {error:?}");
    }
    assert!(!AgentError::NotSet.is_refusal());
    assert!(!AgentError::SessionEnded.is_refusal());
}

#[tokio::test]
async fn a_silent_agent_is_left_at_once() {
    for mood in [Mood::Silent, Mood::SilentWhenAskedToSign] {
        let folder = Folder::new(&format!("{mood:?}"));
        let stand_in = start(&folder.0, vec![key(1)], mood);
        let started = Instant::now();
        let limit = Duration::from_millis(50);
        let asked = tokio::time::timeout(limit, async {
            sign(&mut ask(&stand_in.place).await?, 1).await
        });
        assert!(asked.await.is_err(), "{mood:?}: it answered");
        let spent = started.elapsed();
        assert!(spent < Duration::from_millis(200), "{mood:?}: {spent:?}");
    }
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        #[tokio::test]
        async fn a_place_that_is_no_pipe_is_refused_and_not_waited_for() {
            for place in [
                r"C:\tmp\ssh-abc\agent.1",
                "/tmp/ssh-abc/agent.1",
                "",
                r"\\server\pipe\agent",
                r"\\.\pipe\",
                r"\\.\pipe\a\b",
                r"\\.\pip\u{e9}",
            ] {
                let error = ask(place).await.unwrap_err();
                assert!(matches!(error, AgentError::NoPipe), "{place} {error:?}");
            }
            let folder = Folder::new("slashes");
            let stand_in = start(&folder.0, vec![key(1)], Mood::Signs);
            let place = stand_in.place.to_string_lossy().into_owned();
            for place in [place.replace('\\', "/"), place.replace("pipe", "PIPE"), place.to_uppercase()] {
                assert_eq!(ask(&place).await.unwrap().offers().len(), 1, "{place}");
            }
        }
    } else {
        #[tokio::test]
        async fn a_place_that_is_no_socket_is_refused() {
            let error = ask("/dev/null").await.unwrap_err();
            assert!(matches!(error, AgentError::NotReached(_)), "{error:?}");
        }

        #[tokio::test]
        async fn the_usual_place_is_the_one_that_is_set() {
            for unset in [None, Some(PathBuf::new())] {
                let error = Identities::find(None, &AgentPlace::Usual(unset)).await;
                let error = only_the_agent(error.unwrap_err());
                assert!(matches!(error, AgentError::NotSet), "{error:?}");
            }
            let folder = Folder::new("usual");
            let stand_in = start(&folder.0, vec![key(1)], Mood::Signs);
            let usual = AgentPlace::Usual(Some(stand_in.place.clone()));
            assert_eq!(Identities::find(None, &usual).await.unwrap().offers().len(), 1);
        }
    }
}
