//! No path can make a server's shell do anything but start Git's service with it.

use crate::far::stand_in::Mood;
use crate::far::{Act, At, Far, address, context, open};

const PATHS: [&str; 14] = [
    "/plain/r.git",
    "/a b/\"c\"",
    "/$(touch pwned)`touch pwned`",
    "/x';touch pwned;'",
    "/x\\';touch pwned;'",
    "/x\\\\';touch pwned;#",
    "/!!/!touch/a!b",
    "/x\\!y",
    "/end\\",
    "/$HOME/~/*?[a]{b,c}",
    "/x;touch pwned&touch pwned|touch pwned>pwned",
    "/%PATH%^x<y",
    "/''",
    "/\u{e9}\u{2019}",
];

/// The command as the server gets it, for each path.
fn commands() -> Vec<String> {
    let far = Far::new("shells", Mood::Signs, |_, _| Vec::new());
    let port = far.stops(At::Never, Act::Hang);
    for path in PATHS {
        // An address cannot hold every path as it is.
        let coded: String = path.bytes().map(|byte| format!("%{byte:02X}")).collect();
        let address = address(port, &format!("/{}", &coded[3..]));
        assert_eq!(address.path(), path);
        open(&far.connector(), &context(), &address).unwrap();
    }
    let commands = far.seen.commands.lock().unwrap();
    commands.clone()
}

cfg_if::cfg_if! {
    if #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        #[test]
        fn every_shell_starts_the_service_with_the_path_as_it_is() {
            let commands = commands();
            let folder = std::env::temp_dir().join(format!("gwz-shells-{}", std::process::id()));
            std::fs::create_dir(&folder).unwrap();
            let program = folder.join("git-upload-pack");
            std::fs::write(&program, "#!/bin/sh\nprintf '%s,%s' \"$#\" \"$1\"\n").unwrap();
            std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
            let search = format!("{}:/bin:/usr/bin:/opt/homebrew/bin:/usr/local/bin", folder.display());
            let mut tried = Vec::new();
            for shell in ["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh"] {
                for (path, command) in PATHS.iter().zip(&commands) {
                    let mut child = Command::new(shell);
                    child.args(["-c", command]).current_dir(&folder);
                    child.env("PATH", &search).env("HOME", &folder);
                    let Ok(output) = child.output() else {
                        break;
                    };
                    let found = String::from_utf8_lossy(&output.stdout);
                    assert_eq!(found, format!("1,{path}"), "{shell}: {command}\n{output:?}");
                    tried.push(shell);
                }
            }
            assert!(!folder.join("pwned").exists(), "a path ran a command");
            tried.dedup();
            println!("{tried:?}");
            assert!(tried.contains(&"sh"));
            std::fs::remove_dir_all(&folder).unwrap();
        }
    } else {
        /// With the shell of Git for Windows, which its `sshd` runs commands with.
        #[test]
        fn the_command_is_whole() {
            let commands = commands();
            assert_eq!(commands[0], "git-upload-pack '/plain/r.git'");
            assert_eq!(commands.len(), PATHS.len());
        }
    }
}
