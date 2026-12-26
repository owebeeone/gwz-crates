use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gwz_connect::{
    CallContext, Choice, Connector, Exchange, Failure, FailureKind, Proxy, Report, Service, Shape,
};
use gwz_connect_testkit::{Step, contract, far_end};
use gwz_git_url::Address;
use gwz_http::{Http, Limits, Proxies};

use crate::far::{
    Act, HOST, Mode, Request, Server, address, answer, authority, chunk, head, issued, serve,
    settings, trusted,
};
use crate::proxy_far::{Options, proxy};

type Script = dyn Fn(&Address, Service) -> Vec<Step> + Send + Sync;

/// Does what the script says about one request.
fn play(script: &Script, request: &Request) -> Vec<Act> {
    let target = request.line.split(' ').nth(1).unwrap();
    let list = target.split_once("/info/refs?service=");
    let (path, name) = list.unwrap_or_else(|| target.rsplit_once('/').unwrap());
    let service = match (name, list.is_some()) {
        ("git-upload-pack", true) => Service::UploadPackList,
        ("git-upload-pack", false) => Service::UploadPack,
        ("git-receive-pack", true) => Service::ReceivePackList,
        _ => Service::ReceivePack,
    };
    let result = if list.is_some() {
        "advertisement"
    } else {
        "result"
    };
    let kind = format!("application/x-{name}-{result}");
    let (mut acts, mut opened, mut headed) = (Vec::new(), false, false);
    for step in script(&address(&format!("http://{HOST}{path}")), service) {
        match step {
            Step::Open => opened = true,
            Step::Take | Step::Pause(_) => {}
            Step::Answer(bytes) => {
                if !std::mem::replace(&mut headed, true) {
                    acts.push(head(&kind));
                }
                acts.push(chunk(&bytes));
            }
            Step::Reply(reply) => {
                if !std::mem::replace(&mut headed, true) {
                    acts.push(head(&kind));
                }
                acts.push(chunk(&reply(&request.body)));
            }
            Step::Hang => {
                acts.push(Act::Hang);
                return acts;
            }
            Step::Fail(kind_of) => {
                // What fails after the open is told once the head has arrived.
                let late = matches!(kind_of, FailureKind::ConnectionLost | FailureKind::TimedOut);
                if opened && !headed && late {
                    acts.push(head(&kind));
                }
                acts.push(match kind_of {
                    FailureKind::TimedOut => Act::Hang,
                    FailureKind::SignInRefused => answer(401, "text/plain", b""),
                    FailureKind::ServerRefused => answer(404, "text/plain", b""),
                    FailureKind::Busy => answer(503, "text/plain", b""),
                    // A list with the wrong type is one too, and a transfer has no such check.
                    FailureKind::Protocol if list.is_some() => {
                        answer(200, "text/html", b"<p>sign in</p>")
                    }
                    FailureKind::Protocol => answer(302, "text/plain", b""),
                    _ => Act::Close,
                });
                return acts;
            }
        }
    }
    if !headed {
        acts.push(head(&kind));
    }
    acts.push(Act::Send(b"0\r\n\r\n".to_vec()));
    acts
}

/// The contract's far end counts every push that was opened, which a connector over
/// SSH tells it at once. Over HTTP nothing is sent until the first read, so here the
/// script is told of a push that ended before that, to keep its count exact: a request
/// that is sent twice still makes it one too high.
struct Counting {
    connector: Http,
    script: Arc<Script>,
}

struct Counted {
    exchange: Box<dyn Exchange>,
    unsent: Option<(Address, Arc<Script>)>,
    /// Whether there is a request, which a finish then sends.
    written: bool,
}

impl Connector for Counting {
    fn shape(&self, address: &Address) -> Option<Shape> {
        self.connector.shape(address)
    }

    fn open(
        &self,
        context: &CallContext,
        address: &Address,
        service: Service,
        choice: &Choice,
    ) -> Result<Box<dyn Exchange>, Failure> {
        let exchange = self.connector.open(context, address, service, choice)?;
        let push = service == Service::ReceivePack;
        let unsent = push.then(|| (address.clone(), Arc::clone(&self.script)));
        Ok(Box::new(Counted {
            exchange,
            unsent,
            written: false,
        }))
    }
}

impl Exchange for Counted {
    fn read(&mut self, context: &CallContext, buffer: &mut [u8]) -> Result<usize, Failure> {
        if context.check().is_ok() {
            self.unsent = None;
        }
        self.exchange.read(context, buffer)
    }

    fn write(&mut self, context: &CallContext, data: &[u8]) -> Result<(), Failure> {
        self.written |= !data.is_empty();
        self.exchange.write(context, data)
    }

    fn finish(&mut self, context: &CallContext) -> Result<(), Failure> {
        let finished = self.exchange.finish(context);
        if finished.is_ok() && self.written {
            self.unsent = None;
        }
        finished
    }

    fn report(&self) -> Report {
        self.exchange.report()
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        if let Some((address, script)) = self.unsent.take() {
            script(&address, Service::ReceivePack);
        }
    }
}

/// A server for each scene, so that each has its own way to fail.
fn keeps_the_contract(secure: bool, proxied: bool) {
    let trust = trusted(&format!("contract-{secure}-{proxied}"));
    let script: Arc<Script> = Arc::new(far_end(Shape::Requests));
    let other = issued(&authority("another"), HOST, -1, 100).server();
    let good = trust.server.clone();
    let scenes: Mutex<HashMap<String, Server>> = Mutex::default();
    let address_of = |scene: &str| {
        // A request is held until the first read, so a write neither waits nor fails.
        if scene == "hang-write" || scene == "lose-write" {
            return address("");
        }
        if scene == "fail-unreachable" {
            // Nothing listens there, and the system gives the port to no other test.
            // A proxy that is asked for a whole address can tell it only as a status,
            // so there this one is reached without the proxy.
            let host = if proxied && !secure {
                "localhost"
            } else {
                HOST
            };
            let scheme = if secure { "https" } else { "http" };
            return address(&format!("{scheme}://{host}:1/{scene}"));
        }
        let mut scenes = scenes.lock().unwrap();
        let server = scenes.entry(scene.to_owned()).or_insert_with(|| {
            let mode = match scene {
                // Only encrypted can these two happen.
                "hang-open" => Mode::Mute,
                "fail-server-identity" => Mode::Tls(other.clone()),
                _ if secure => Mode::Tls(good.clone()),
                _ => Mode::Plain,
            };
            let script = Arc::clone(&script);
            serve(mode, move |request| play(&*script, request))
        });
        server.address(scene)
    };
    let limits = Limits {
        silence: Some(Duration::from_secs(4)),
        ..Limits::default()
    };
    let far = proxied.then(|| proxy(Options::default()));
    let mut told = settings(Some(&trust.file), limits);
    if let Some(far) = &far {
        told.proxies = Proxies {
            all: Some(("all_proxy", Proxy(far.url("")))),
            no_proxy: Some("localhost".to_owned()),
            ..Proxies::default()
        };
    }
    let connector = Http::new(told);
    let script = Arc::clone(&script);
    contract(&Counting { connector, script }, &address_of, None);
}

#[test]
fn it_keeps_the_contract_in_the_clear() {
    keeps_the_contract(false, false);
}

#[test]
fn it_keeps_the_contract_over_tls() {
    keeps_the_contract(true, false);
}

#[test]
fn it_keeps_the_contract_in_the_clear_through_a_proxy() {
    keeps_the_contract(false, true);
}

#[test]
fn it_keeps_the_contract_through_a_tunnel() {
    keeps_the_contract(true, true);
}
