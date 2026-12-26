#![allow(unsafe_code)]

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{SEC_E_INTERNAL_ERROR, SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows_sys::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DeleteSecurityContext, FreeCredentialsHandle, ISC_REQ_CONNECTION,
    ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW, SECBUFFER_CHANNEL_BINDINGS, SECBUFFER_TOKEN,
    SECBUFFER_VERSION, SECPKG_CRED, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer,
    SecBufferDesc,
};
use windows_sys::Win32::Security::Credentials::SecHandle;

use crate::Package;

/// Whether this system has a [`Session`] to sign in with.
pub const SESSIONS: bool = true;

/// The longest token that is taken from Windows. Those of Kerberos may have 48,000 bytes.
const TOKEN: usize = 64 * 1024;
const NONE: SecHandle = SecHandle {
    dwLower: 0,
    dwUpper: 0,
};

/// The session's credentials as Windows lends them, given back when dropped.
struct Credentials(SecHandle);

impl Credentials {
    fn new(package: Package, direction: SECPKG_CRED) -> Result<Self, u32> {
        let name = wide(package.name());
        let (mut handle, mut expiry) = (NONE, 0);
        // SAFETY: `name` ends in zero and lives through the call, as do the two places
        // for the answer. No identity means that of the user's session.
        let status = unsafe {
            AcquireCredentialsHandleW(
                null(),
                name.as_ptr(),
                direction,
                null(),
                null(),
                None,
                null(),
                &mut handle,
                &mut expiry,
            )
        };
        match status {
            SEC_E_OK => Ok(Self(handle)),
            error => Err(error as u32),
        }
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        // SAFETY: the handle is one that Windows gave, and is given back once.
        unsafe { FreeCredentialsHandle(&self.0) };
    }
}

/// How far a sign-in is, deleted when dropped.
struct Progress(SecHandle);

impl Drop for Progress {
    fn drop(&mut self) {
        // SAFETY: the handle is one that Windows gave, and is deleted once.
        unsafe { DeleteSecurityContext(&self.0) };
    }
}

/// A sign-in at one server with the user's Windows session. A call may ask a domain
/// controller, and so take long.
pub struct Session {
    // Dropped in this order.
    progress: Option<Progress>,
    credentials: Credentials,
    /// The server as Windows names a service, ending in zero.
    target: Vec<u16>,
}

impl Session {
    /// Begins to sign in at the web server `host`. A failure is the number that Windows
    /// gives it.
    pub fn new(package: Package, host: &str) -> Result<Self, u32> {
        Ok(Self {
            progress: None,
            credentials: Credentials::new(package, SECPKG_CRED_OUTBOUND)?,
            target: wide(&format!("HTTP/{host}")),
        })
    }

    /// What to send to the server next, after it has sent `received`, which is `None`
    /// at first. `binding` is what ties the sign-in to the encrypted connection, in the
    /// words of RFC 5929, and is the same for each step.
    pub fn step(
        &mut self,
        binding: Option<&[u8]>,
        received: Option<&[u8]>,
    ) -> Result<Vec<u8>, u32> {
        let mut input = Input::new(binding, received);
        let mut output = vec![0; TOKEN];
        let mut token = buffer(SECBUFFER_TOKEN, &mut output);
        let mut outputs = list(std::slice::from_mut(&mut token));
        let (mut next, mut said, mut expiry) = (NONE, 0, 0);
        let before = self.progress.as_ref();
        // SAFETY: all pointers are to values that live through the call, and the lengths
        // are theirs. Windows writes no more than the length it is given of `output`, as
        // it is not asked to allocate.
        let status = unsafe {
            InitializeSecurityContextW(
                &self.credentials.0,
                before.map_or(null(), |progress| &progress.0),
                self.target.as_ptr(),
                ISC_REQ_CONNECTION | ISC_REQ_MUTUAL_AUTH,
                0,
                SECURITY_NATIVE_DREP,
                &input.list(),
                0,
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
        let length = token.cbBuffer as usize;
        match status {
            SEC_E_OK | SEC_I_CONTINUE_NEEDED if length <= output.len() => {
                output.truncate(length);
                Ok(output)
            }
            _ => Err(SEC_E_INTERNAL_ERROR as u32),
        }
    }
}

// SAFETY: Windows lets any thread use the two handles, one at a time, and `step` needs
// the session for itself.
unsafe impl Send for Session {}

/// What Windows is told in a step, and the memory that its list points to.
struct Input {
    _received: Vec<u8>,
    _binding: Vec<u32>,
    buffers: Vec<SecBuffer>,
}

impl Input {
    fn new(binding: Option<&[u8]>, received: Option<&[u8]>) -> Self {
        let mut copy = received.unwrap_or_default().to_vec();
        let mut words = binding.map(bound).unwrap_or_default();
        let mut buffers = Vec::new();
        if received.is_some() {
            buffers.push(buffer(SECBUFFER_TOKEN, &mut copy));
        }
        if let Some(binding) = binding {
            buffers.push(SecBuffer {
                cbBuffer: (HEAD + binding.len()) as u32,
                BufferType: SECBUFFER_CHANNEL_BINDINGS,
                pvBuffer: words.as_mut_ptr().cast(),
            });
        }
        Self {
            _received: copy,
            _binding: words,
            buffers,
        }
    }

    /// Only good as long as this lives and does not move.
    fn list(&mut self) -> SecBufferDesc {
        list(&mut self.buffers)
    }
}

/// How long `SEC_CHANNEL_BINDINGS` is: eight numbers.
const HEAD: usize = 32;

/// `SEC_CHANNEL_BINDINGS` with `data` behind it, which only its last two numbers tell of.
/// It is made of numbers so that it is aligned as they are.
fn bound(data: &[u8]) -> Vec<u32> {
    let mut words = vec![0, 0, 0, 0, 0, 0, data.len() as u32, HEAD as u32];
    words.extend(data.chunks(4).map(|four| {
        let mut word = [0; 4];
        word[..four.len()].copy_from_slice(four);
        u32::from_ne_bytes(word)
    }));
    words
}

fn buffer(kind: u32, data: &mut [u8]) -> SecBuffer {
    SecBuffer {
        cbBuffer: data.len() as u32,
        BufferType: kind,
        pvBuffer: data.as_mut_ptr().cast(),
    }
}

fn list(buffers: &mut [SecBuffer]) -> SecBufferDesc {
    SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: buffers.len() as u32,
        pBuffers: match buffers.is_empty() {
            true => null_mut(),
            false => buffers.as_mut_ptr(),
        },
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
