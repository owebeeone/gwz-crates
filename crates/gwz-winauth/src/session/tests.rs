use windows_sys::Win32::Security::Authentication::Identity::{
    ASC_REQ_CONNECTION, AcceptSecurityContext, SECPKG_CRED_INBOUND,
};

use super::*;

/// The server's side, which this same user's session can be.
struct Server {
    progress: Option<Progress>,
    credentials: Credentials,
}

impl Server {
    fn new(package: Package) -> Self {
        Self {
            progress: None,
            credentials: Credentials::new(package, SECPKG_CRED_INBOUND).unwrap(),
        }
    }

    /// What to answer to `received`, and whether that was the last of it.
    fn step(&mut self, binding: &[u8], received: &[u8]) -> Result<(Vec<u8>, bool), u32> {
        let mut input = Input::new(Some(binding), Some(received));
        let mut output = vec![0; TOKEN];
        let mut token = buffer(SECBUFFER_TOKEN, &mut output);
        let mut outputs = list(std::slice::from_mut(&mut token));
        let (mut next, mut said, mut expiry) = (NONE, 0, 0);
        let before = self.progress.as_ref();
        // SAFETY: as in `Session::step`.
        let status = unsafe {
            AcceptSecurityContext(
                &self.credentials.0,
                before.map_or(null(), |progress| &progress.0),
                &input.list(),
                ASC_REQ_CONNECTION,
                SECURITY_NATIVE_DREP,
                &mut next,
                &mut outputs,
                &mut said,
                &mut expiry,
            )
        };
        if status < 0 {
            return Err(status as u32);
        }
        if self.progress.is_none() {
            self.progress = Some(Progress(next));
        }
        output.truncate(token.cbBuffer as usize);
        Ok((output, status == SEC_E_OK))
    }
}

/// Signs in, and gives how many tokens the client sent, or the number of the refusal.
fn sign_in(package: Package, theirs: &[u8], ours: Option<&[u8]>) -> Result<u32, u32> {
    let mut client = Session::new(package, "localhost").unwrap();
    let mut server = Server::new(package);
    let mut received = None;
    for sent in 1..5 {
        let token = client.step(ours, received.as_deref()).unwrap();
        assert!(!token.is_empty());
        let (answer, done) = server.step(theirs, &token)?;
        if done {
            return Ok(sent);
        }
        received = Some(answer);
    }
    panic!("it did not end");
}

const RIGHT: &[u8] = b"tls-server-end-point:0123456789abcdef0123456789abcdef";
const WRONG: &[u8] = b"tls-server-end-point:0123456789abcdef0123456789abcdeX";
/// What Windows calls `SEC_E_BAD_BINDINGS`.
const BAD_BINDINGS: u32 = 0x8009_0346;

#[test]
fn the_session_signs_in_and_is_tied_to_the_connection() {
    for package in [Package::Negotiate, Package::Ntlm] {
        assert_eq!(sign_in(package, RIGHT, Some(RIGHT)), Ok(2), "{package:?}");
        assert_eq!(sign_in(package, RIGHT, Some(WRONG)), Err(BAD_BINDINGS));
        assert_eq!(sign_in(package, RIGHT, None), Err(BAD_BINDINGS));
    }
}

#[test]
fn an_answer_that_is_none_is_a_failure_and_not_a_token() {
    for package in [Package::Negotiate, Package::Ntlm] {
        let mut client = Session::new(package, "localhost").unwrap();
        client.step(None, None).unwrap();
        assert!(client.step(None, Some(b"nonsense")).is_err());
        assert!(client.step(None, Some(b"")).is_err());
    }
}
