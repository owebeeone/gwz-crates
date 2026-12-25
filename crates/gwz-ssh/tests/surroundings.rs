//! What the environment says, read in a process of its own.

use std::env;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use gwz_ssh::{AgentPlace, Settings};

const NAMES: [&str; 5] = [
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "USERPROFILE",
    "SSH_AUTH_SOCK",
];

/// The home folder and the place of the agent under these variables alone.
fn read(variables: &[(&str, &Path)]) -> (String, String) {
    let mut child = Command::new(env::current_exe().unwrap());
    child.args(["--exact", "the_part_of_the_child", "--nocapture"]);
    for name in NAMES {
        child.env_remove(name);
    }
    child.env("GWZ_SSH_TEST_READ", "1");
    child.envs(variables.iter().map(|(name, value)| (name, value)));
    let output = child.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    let find = |name: &str| {
        let start = said.find(name).unwrap() + name.len();
        said[start..].lines().next().unwrap().to_owned()
    };
    (find("home="), find("agent="))
}

/// It has nothing to do on its own.
#[test]
fn the_part_of_the_child() {
    if env::var_os("GWZ_SSH_TEST_READ").is_none() {
        return;
    }
    let settings = Settings::from_environment(None).unwrap();
    assert_eq!(settings.limits.silence, None);
    let AgentPlace::Usual(agent) = settings.agent else {
        panic!("the usual agent is meant");
    };
    let agent = agent.map(|place| place.display().to_string());
    println!("\nhome={}", settings.home.display());
    println!("agent={}", agent.unwrap_or_default());
}

#[test]
fn a_program_says_how_long_a_server_may_be_silent() {
    let silence = Some(Duration::from_secs(3));
    let settings = Settings::from_environment(silence).unwrap();
    assert_eq!(settings.limits.silence, silence);
    assert_eq!(settings.git.unwrap(), Path::new("git"));
}

cfg_if::cfg_if! {
    if #[cfg(windows)] {
        /// The order of libgit2, which takes only a folder that is there.
        #[test]
        fn the_home_folder_is_where_known_hosts_was_before() {
            let folder = env::temp_dir();
            let text = folder.display().to_string();
            let (drive, path) = text.split_at(2);
            let (drive, path) = (Path::new(drive), Path::new(path));
            let nowhere = folder.join("gwz-ssh-no-such-folder");
            let profile = Path::new("C:\\Users");
            for (expected, variables) in [
                (&*folder, vec![("HOME", &*folder), ("USERPROFILE", profile)]),
                (&*folder, vec![("HOME", &*nowhere), ("HOMEDRIVE", drive), ("HOMEPATH", path), ("USERPROFILE", profile)]),
                (profile, vec![("HOME", &*nowhere), ("USERPROFILE", profile)]),
            ] {
                assert_eq!(Path::new(&read(&variables).0), expected, "{variables:?}");
            }
        }
    } else {
        #[test]
        fn the_home_folder_is_where_known_hosts_was_before() {
            let home = Path::new("/some/home");
            assert_eq!(read(&[("HOME", home)]).0, "/some/home");
            // Without it the system knows one.
            let usual = read(&[]).0;
            assert!(usual.starts_with('/'), "{usual}");
        }
    }
}

#[test]
fn an_agent_that_is_nowhere_is_not_set() {
    let home = env::temp_dir();
    let named = |place| read(&[("HOME", &home), ("SSH_AUTH_SOCK", Path::new(place))]).1;
    assert_eq!(named("/some/agent"), "/some/agent");
    assert_eq!(named(""), "");
}
