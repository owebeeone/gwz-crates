//! `fill` against real `git`, with helpers that count how often they are asked.
//! Every run has its own home and no system settings.

use std::path::PathBuf;
use std::thread::sleep;
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel};
use gwz_credentials::{Answer, HelperError, fill};
use gwz_process::Program;

const ADDRESS: &str = "https://example.com/a/b.git";

/// A home directory of its own, removed at the end.
struct Home {
    path: PathBuf,
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The helper program, beside this test program.
fn actor() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.push("examples");
    path.push(format!("credential-actor{}", std::env::consts::EXE_SUFFIX));
    path
}

fn slashed(path: &std::path::Path) -> String {
    path.to_str().unwrap().replace('\\', "/")
}

impl Home {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("gwz-credentials-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("bin")).unwrap();
        Self { path }
    }

    fn log_path(&self) -> String {
        slashed(&self.path.join("log"))
    }

    /// A `helper =` value that runs the actor as a shell command.
    fn helper(&self, mode: &str) -> String {
        format!(
            "\"!'{}' '{}' '{mode}'\"",
            slashed(&actor()),
            self.log_path()
        )
    }

    /// Writes `[credential]` with the given helpers, then `more`.
    fn config(&self, helpers: &[String], more: &str) {
        let mut text = String::from("[credential]\n");
        for helper in helpers {
            text.push_str(&format!("\thelper = {helper}\n"));
        }
        text.push_str(more);
        std::fs::write(self.path.join(".gitconfig"), text).unwrap();
    }

    fn git(&self) -> Program {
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

    fn fill(&self, address: &str, username: Option<&str>) -> Result<Answer, HelperError> {
        fill(&within(60), self.git(), address, username)
    }

    /// What the helpers were asked, one line each.
    fn asked(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.path.join("log")).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }
}

fn within(seconds: u64) -> CallContext {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    CallContext::new(Cancel::new(), Some(deadline))
}

fn answered(result: Result<Answer, HelperError>) -> (String, String) {
    let answer = result.unwrap();
    (
        answer.username.expose().to_owned(),
        answer.password.expose().to_owned(),
    )
}

fn pair(username: &str, password: &str) -> (String, String) {
    (username.to_owned(), password.to_owned())
}

#[test]
fn the_helper_is_given_the_address_in_parts() {
    let cases = [
        (ADDRESS, "get protocol=https host=example.com"),
        (
            "http://127.0.0.1:8080/x.git",
            "get protocol=http host=127.0.0.1:8080",
        ),
        ("https://[::1]:8443/x", "get protocol=https host=[::1]:8443"),
    ];
    for (number, (address, asked)) in cases.into_iter().enumerate() {
        let home = Home::new(&format!("parts{number}"));
        home.config(&[home.helper("answer:p")], "");
        assert_eq!(answered(home.fill(address, None)).1, "p", "{address}");
        // A user name is passed on as it is, whatever it holds.
        home.fill(address, Some("a@evil.test/ b\\")).unwrap();
        let named = format!("{asked} username=a@evil.test/ b\\");
        assert_eq!(home.asked(), [asked, &named], "{address}");
    }
}

#[test]
fn settings_choose_the_user_and_the_path() {
    let home = Home::new("settings");
    home.config(
        &[home.helper("answer:p")],
        "\tuseHttpPath = true\n\tusername = configured\n",
    );
    assert_eq!(answered(home.fill(ADDRESS, None)), pair("u", "p"));
    home.fill(ADDRESS, Some("given")).unwrap();
    assert_eq!(
        home.asked(),
        [
            "get protocol=https host=example.com path=a/b.git username=configured",
            "get protocol=https host=example.com path=a/b.git username=given",
        ]
    );
}

#[test]
fn helpers_are_asked_in_order_until_one_answers() {
    let home = Home::new("order");
    home.config(
        &[
            home.helper("nothing"),
            home.helper("answer:second"),
            home.helper("answer:third"),
        ],
        "",
    );
    assert_eq!(answered(home.fill(ADDRESS, None)).1, "second");
    assert_eq!(home.asked().len(), 2);
}

#[test]
fn an_empty_helper_resets_the_list_and_a_url_section_adds_to_it() {
    let home = Home::new("reset");
    let section = format!(
        "[credential \"https://example.com\"]\n\thelper = {}\n",
        home.helper("answer:url")
    );
    home.config(
        &[home.helper("answer:dropped"), "\"\"".to_owned()],
        &section,
    );
    assert_eq!(answered(home.fill(ADDRESS, None)).1, "url");
    assert_eq!(home.asked().len(), 1);
}

#[test]
fn a_bare_name_and_an_absolute_path_are_helpers() {
    let home = Home::new("forms");
    let name = format!("git-credential-counting{}", std::env::consts::EXE_SUFFIX);
    std::fs::copy(actor(), home.path.join("bin").join(name)).unwrap();
    let log = home.log_path();
    home.config(&[format!("counting {log} answer:named")], "");
    assert_eq!(answered(home.fill(ADDRESS, None)).1, "named");
    home.config(&[format!("{} {log} answer:path", slashed(&actor()))], "");
    assert_eq!(answered(home.fill(ADDRESS, None)).1, "path");
    assert_eq!(home.asked().len(), 2);
}

#[test]
fn line_ends_on_a_password_are_removed_and_nothing_else() {
    let cases = [
        ("crlf:p", "p"),
        ("answer:p~", "p"),
        ("answer:+p+q++", " p q  "),
        ("answer:", ""),
    ];
    for (number, (mode, password)) in cases.into_iter().enumerate() {
        let home = Home::new(&format!("ends{number}"));
        home.config(&[home.helper(mode)], "");
        assert_eq!(answered(home.fill(ADDRESS, None)).1, password, "{mode}");
    }
}

#[test]
fn a_second_carriage_return_is_removed_or_refused() {
    let home = Home::new("returns");
    home.config(&[home.helper("answer:p~~")], "");
    // Newer versions of Git refuse it themselves.
    match home.fill(ADDRESS, None) {
        Ok(answer) => assert_eq!(answer.password.expose(), "p"),
        Err(error) => assert!(matches!(error, HelperError::BadAnswer(_)), "{error:?}"),
    }
}

#[test]
fn no_helper_a_declining_one_and_a_failing_one_differ() {
    let home = Home::new("none");
    home.config(&[], "");
    let error = home.fill(ADDRESS, None).unwrap_err();
    assert!(matches!(error, HelperError::NoneConfigured), "{error:?}");

    for mode in ["nothing", "user", "quit"] {
        home.config(&[home.helper(mode)], "");
        let error = home.fill(ADDRESS, None).unwrap_err();
        assert!(matches!(error, HelperError::Declined), "{mode}: {error:?}");
    }

    home.config(&[home.helper("nothing"), home.helper("fail:3")], "");
    let error = home.fill(ADDRESS, None).unwrap_err();
    assert!(
        matches!(error, HelperError::Failed { code: Some(3), .. }),
        "{error:?}"
    );
    assert!(!format!("{error} {error:?}").contains("NOT-A-SECRET"));
}

#[test]
fn a_missing_helper_has_failed_and_is_named() {
    let home = Home::new("missing");
    for (helper, name) in [("nosuch", "nosuch"), ("/no/such/program", "program")] {
        home.config(&[helper.to_owned()], "");
        let error = home.fill(ADDRESS, None).unwrap_err();
        assert!(
            matches!(&error, HelperError::Failed { helper: Some(found), code: Some(code) }
                if found == name && *code != 0),
            "{error:?}"
        );
    }
}

#[test]
fn shell_text_is_not_repeated() {
    let home = Home::new("shelltext");
    home.config(
        &["\"!f() { echo password=MARKER >&2; exit 7; }; f\"".to_owned()],
        "",
    );
    let error = home.fill(ADDRESS, None).unwrap_err();
    let shown = format!("{error} {error:?}");
    assert!(
        matches!(
            error,
            HelperError::Failed {
                helper: None,
                code: Some(7)
            }
        ),
        "{shown}"
    );
    assert!(!shown.contains("MARKER"), "{shown}");
}

#[test]
fn an_answer_shows_nothing_and_one_that_is_not_text_is_bad() {
    let home = Home::new("debug");
    home.config(&[home.helper("answer:MARKER")], "");
    let answer = home.fill(ADDRESS, None).unwrap();
    let shown = format!("{answer:?}");
    assert!(
        !shown.contains("MARKER") && !shown.contains("\"u\""),
        "{shown}"
    );

    home.config(&[home.helper("bytes")], "");
    let error = home.fill(ADDRESS, None).unwrap_err();
    assert!(matches!(error, HelperError::BadAnswer(_)), "{error:?}");
}

#[test]
fn a_hostile_address_starts_nothing() {
    let home = Home::new("hostile");
    home.config(&[home.helper("answer:p")], "");
    let addresses = [
        "https://example.com/x\nhost=evil.test",
        "https://example.com/x\rhost=evil.test",
        "https://exa%0ample.com/x",
        "https://example.com/%0dx",
        "https://user%00@example.com/x",
        "https://a@example.com/x",
        "https://a:p@example.com/x",
        "https://evil.test\\@example.com/x",
        "https://example.com%2f.evil.test/x",
        "https://example.com .evil.test/x",
        "https:///x",
        // The host that Git reads is only the start of the one written.
        "ssh://example.com?.evil.test/x",
        "ssh://example.com#.evil.test:22",
        "ssh://example.com:22#.evil.test",
        "ssh://example.com:22.evil.test/x",
        "ssh://example.com:22:33/x",
        "ssh://[example.com]/x",
        "ssh://[::1].evil.test/x",
        // Its letters stand for the plain name.
        "https://\u{ff45}xample.com/x",
        "example.com:x.git",
    ];
    for address in addresses {
        let refused = matches!(home.fill(address, None), Err(HelperError::BadAddress(_)));
        assert!(refused, "{address:?}");
    }
    let error = home.fill(ADDRESS, Some("a\nhost=evil.test")).unwrap_err();
    assert!(matches!(error, HelperError::BadAddress(_)), "{error:?}");
    assert!(home.asked().is_empty());
}

#[test]
fn the_settings_of_a_repository_are_not_read() {
    let home = Home::new("repository");
    let repository = home.path.join("repository");
    let made = home
        .git()
        .args(["init", "--quiet"])
        .arg(&repository)
        .run(&within(60), 1 << 20)
        .unwrap();
    assert!(made.status.success());
    let config = repository.join(".git/config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "[credential]\n\thelper = {}\n",
        home.helper("answer:local")
    ));
    std::fs::write(&config, text).unwrap();
    home.config(&[], "");

    // As when gwz runs inside a hook, or in the repository itself.
    for variable in ["GIT_DIR", "GIT_COMMON_DIR"] {
        let git = home
            .git()
            .env(variable, repository.join(".git"))
            .current_dir(&repository);
        let error = fill(&within(60), git, ADDRESS, None).unwrap_err();
        assert!(
            matches!(error, HelperError::NoneConfigured),
            "{variable} {error:?}"
        );
    }
    assert!(home.asked().is_empty());
}

#[test]
fn a_hanging_helper_is_ended_by_the_deadline_and_by_cancel() {
    for cancelled in [false, true] {
        let home = Home::new(&format!("hang{cancelled}"));
        home.config(&[home.helper("hang")], "");
        let cancel = Cancel::new();
        let deadline = (!cancelled).then(|| Instant::now() + Duration::from_millis(1200));
        let call = CallContext::new(cancel.clone(), deadline);
        let began = Instant::now();
        let error = std::thread::scope(|scope| {
            if cancelled {
                scope.spawn(|| {
                    while home.asked().is_empty() && began.elapsed() < Duration::from_secs(20) {
                        sleep(Duration::from_millis(20));
                    }
                    cancel.cancel();
                });
            }
            fill(&call, home.git(), ADDRESS, None).unwrap_err()
        });
        if cancelled {
            assert!(matches!(error, HelperError::Cancelled), "{error:?}");
        } else {
            assert!(matches!(error, HelperError::TimedOut), "{error:?}");
        }
        // Left alive, the helper would now write its mark.
        sleep(Duration::from_secs(3));
        assert!(!home.path.join("log.alive").exists());
    }
}

#[test]
fn what_a_helper_that_answered_started_lives_on() {
    let home = Home::new("stays");
    home.config(&[home.helper("spawn")], "");
    assert_eq!(answered(home.fill(ADDRESS, None)), pair("u", "p"));
    let mark = home.path.join("log.alive");
    let end = Instant::now() + Duration::from_secs(20);
    while !mark.exists() && Instant::now() < end {
        sleep(Duration::from_millis(50));
    }
    assert!(mark.exists());
}

#[test]
fn a_git_that_is_not_there_is_said_to_be_missing() {
    let home = Home::new("nogit");
    let git = Program::new(home.path.join("no-git"));
    let error = fill(&within(60), git, ADDRESS, None).unwrap_err();
    assert!(
        matches!(&error, HelperError::GitNotStarted(source)
            if source.kind() == std::io::ErrorKind::NotFound),
        "{error:?}"
    );
}
