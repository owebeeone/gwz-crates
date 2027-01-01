//! A far end that asks for a sign-in, and credential helpers that are small scripts.

use std::fs;
use std::path::PathBuf;

use gwz_connect::{
    Choice, Connector, Exchange, Failure, NameAlone, Redirects, Service, SignInRules,
};
use gwz_git_url::Address;
use gwz_http::{Git, Http, Limits, Settings};

use crate::far::{Act, Folder, HOST, Request, Server, address, context, good, read_all, settings};

/// `user:password` as a server reads it.
pub fn basic(pair: &str) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = String::new();
    pair.bytes().for_each(|byte| bits += &format!("{byte:08b}"));
    let mut out = String::from("Basic ");
    for six in bits.as_bytes().chunks(6) {
        let six = format!("{:0<6}", String::from_utf8_lossy(six));
        out.push(SET[usize::from_str_radix(&six, 2).unwrap()] as char);
    }
    while !(out.len() - "Basic ".len()).is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// A 401 that offers `offer`, with `words` for people.
pub fn challenge(offer: &str, words: &str) -> Vec<Act> {
    let head = format!(
        "HTTP/1.1 401 x\r\nWWW-Authenticate: {offer}\r\nContent-Type: text/plain\r\n\
         Content-Length: {}\r\n\r\n",
        words.len()
    );
    vec![Act::Send([head.as_bytes(), words.as_bytes()].concat())]
}

/// Answers as [`good`] does where the request has the `pair` of its path, and else asks.
pub fn guarded(
    pair: impl Fn(&str) -> Option<String> + Send + Sync,
) -> impl Fn(&Request) -> Vec<Act> + Send + Sync {
    move |request| {
        let target = request.line.split(' ').nth(1).unwrap();
        match pair(target) {
            Some(pair) if request.header("authorization") != Some(&basic(&pair)) => {
                challenge("Basic realm=\"x\"", "who are you")
            }
            _ => good(request),
        }
    }
}

/// Git with settings of its own, whose credential helper is a shell function that counts
/// its calls and then does `does`.
pub struct Helper {
    folder: Folder,
    pub git: Git,
}

impl Helper {
    pub fn new(name: &str, does: Option<&str>) -> Self {
        let folder = Folder::new(name);
        let count = folder
            .0
            .join("count")
            .display()
            .to_string()
            .replace('\\', "/");
        let helper = does.map(|does| {
            let does = does.replace('\\', "\\\\").replace('"', "\\\"");
            format!(
                "[credential]\n\thelper = \"!f() {{ test $1 = get || exit 0; \
                 echo >> '{count}'; {does}; }}; f\"\n"
            )
        });
        let config = folder.write("gitconfig", &helper.unwrap_or_default());
        let home = folder.0.clone().into_os_string();
        let set = |name: &str, value: &std::ffi::OsStr| (name.into(), value.to_owned());
        let git = Git {
            environment: vec![
                set("HOME", &home),
                set("USERPROFILE", &home),
                set("XDG_CONFIG_HOME", &home),
                set("GIT_CONFIG_GLOBAL", config.as_os_str()),
                set("GIT_CONFIG_NOSYSTEM", "1".as_ref()),
            ],
            ..Git::default()
        };
        Self { folder, git }
    }

    /// Answers with `user` and `password`.
    pub fn gives(name: &str, user: &str, password: &str) -> Self {
        let does = format!("echo username={user}; echo password={password}");
        Self::new(name, Some(&does))
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.folder.0.join(name)
    }

    pub fn calls(&self) -> usize {
        let count = fs::read_to_string(self.file("count"));
        count.map_or(0, |count| count.lines().count())
    }

    pub fn connector(&self, ca: Option<&PathBuf>, limits: Limits) -> Http {
        let git = self.git.clone();
        let http = Http::new(Settings {
            git,
            ..settings(ca, limits)
        });
        // The same on every system.
        http.ruled_by(|| Ok(names(NameAlone::Try)))
    }

    pub fn plain(&self) -> Http {
        self.connector(None, Limits::default())
    }
}

pub fn names(name_alone: NameAlone) -> SignInRules {
    SignInRules {
        name_alone,
        ..SignInRules::default()
    }
}

/// The address of `path` with `userinfo` before the host.
pub fn with_user(server: &Server, userinfo: &str, path: &str) -> Address {
    address(&format!("http://{userinfo}@{HOST}:{}/{path}", server.port))
}

pub fn refusing(
    connector: &Http,
    address: &Address,
    service: Service,
) -> Result<Box<dyn Exchange>, Failure> {
    let choice = Choice {
        redirects: Redirects::Refuse,
        ..Choice::default()
    };
    connector.open(&context(), address, service, &choice)
}

/// A push of `body`, written in parts of `part` bytes, and the answer to it.
pub fn push(
    connector: &Http,
    address: &Address,
    body: &[u8],
    part: usize,
) -> Result<Vec<u8>, Failure> {
    let mut exchange = connector.open(
        &context(),
        address,
        Service::ReceivePack,
        &Choice::default(),
    )?;
    for part in body.chunks(part) {
        exchange.write(&context(), part)?;
    }
    let answer = read_all(&mut *exchange)?;
    exchange.finish(&context())?;
    Ok(answer)
}
