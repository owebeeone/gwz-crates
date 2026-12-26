//! Reading a certificate, which rustls does not tell all of.

use aws_lc_rs::digest::{Algorithm, SHA256, SHA384, SHA512, digest};

/// The first element of `input`: its tag and what is in it. `input` moves past it.
pub(crate) fn next<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first >= 0x80 {
        let (bytes, after) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if bytes.len() > 4 {
            return None;
        }
        length = bytes
            .iter()
            .fold(0, |all, &byte| (all << 8) | usize::from(byte));
        rest = after;
    }
    let (content, after) = rest.split_at_checked(length)?;
    *input = after;
    Some((tag, content))
}

/// What is in the first element of `input`.
pub(crate) fn inside(mut input: &[u8]) -> Option<&[u8]> {
    next(&mut input).map(|(_, content)| content)
}

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1];
const ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4];
const SHA2: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2];
const SHA1: &[u8] = &[0x2b, 0x0e, 3, 2, 0x1a];

/// What ties a sign-in to an encrypted connection to the server of `certificate`:
/// `tls-server-end-point` of RFC 5929, with the hash that the certificate is signed with.
/// `None` if it is signed in a way that names no such hash, as Ed25519.
pub(crate) fn end_point(certificate: &[u8]) -> Option<Vec<u8>> {
    let mut parts = inside(certificate)?;
    let _signed = next(&mut parts)?;
    let hash = signed_with(next(&mut parts)?.1)?;
    let mut binding = b"tls-server-end-point:".to_vec();
    binding.extend_from_slice(digest(hash, certificate).as_ref());
    Some(binding)
}

/// The hash of the algorithm `named`. For the old MD5 and SHA-1 it is SHA-256.
fn signed_with(mut named: &[u8]) -> Option<&'static Algorithm> {
    let (_, name) = next(&mut named)?;
    if let Some(kind) = name.strip_prefix(RSA) {
        return match kind {
            [4 | 5 | 11] => Some(&SHA256),
            [12] => Some(&SHA384),
            [13] => Some(&SHA512),
            // RSA-PSS names its hash apart, and SHA-1 by saying nothing.
            [10] => match inside(named).and_then(|mut told| next(&mut told)) {
                Some((0xa0, hash)) => hashes(inside(inside(hash)?)?),
                _ => Some(&SHA256),
            },
            _ => None,
        };
    }
    match name.strip_prefix(ECDSA)? {
        [1] | [3, 2] => Some(&SHA256),
        [3, 3] => Some(&SHA384),
        [3, 4] => Some(&SHA512),
        _ => None,
    }
}

fn hashes(name: &[u8]) -> Option<&'static Algorithm> {
    match name.strip_prefix(SHA2) {
        Some([1]) => Some(&SHA256),
        Some([2]) => Some(&SHA384),
        Some([3]) => Some(&SHA512),
        _ => (name == SHA1).then_some(&SHA256),
    }
}

cfg_if::cfg_if! {
    if #[cfg(test)] {
        mod tests;
    }
}
