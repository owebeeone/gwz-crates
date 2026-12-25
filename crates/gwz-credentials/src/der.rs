//! Two forms of private keys that the SSH library does not read, put into forms
//! that it does. Both are DER, which is a tag, a length and a content, nested.

use crate::secret::Wiped;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 2;
const OCTETS: u8 = 4;
const NAME: u8 = 6;
/// The place for the curve in SEC 1.
const CURVE: u8 = 0xa0;

/// `key`, an RSA key as PKCS#1 has it, in the envelope of PKCS#8. The library
/// reads PKCS#1 only from text, and leaves copies of that behind.
pub(crate) fn rsa_in_pkcs8(key: &[u8]) -> Wiped {
    // Version 0, and the name of RSA.
    const START: &[u8] = &[
        2, 1, 0, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0,
    ];
    wrap(SEQUENCE, &[START, &wrap(OCTETS, &[key]).0])
}

/// The ECDSA key of a PKCS#8 that describes its curve instead of naming it, as
/// that of the `ssh-keygen` of macOS does, as SEC 1 with the curve's name.
pub(crate) fn ec_with_named_curve(key: &[u8]) -> Option<Wiped> {
    const EC: &[u8] = &[NAME, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
    let (envelope, _) = take(SEQUENCE, key)?;
    let (_, rest) = take(INTEGER, envelope)?;
    let (kind, rest) = take(SEQUENCE, rest)?;
    let (curve, _) = take(SEQUENCE, kind.strip_prefix(EC)?)?;
    let (_, curve) = take(INTEGER, curve)?;
    let (field, _) = take(SEQUENCE, curve)?;
    let (_, field) = take(NAME, field)?;
    let (prime, _) = take(INTEGER, field)?;
    // By its size, which is enough among the curves that SSH knows. The first two
    // begin with a zero.
    let name: &[u8] = match prime.len() {
        33 => &[NAME, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
        49 => &[NAME, 5, 0x2b, 0x81, 4, 0, 34],
        66 => &[NAME, 5, 0x2b, 0x81, 4, 0, 35],
        _ => return None,
    };
    let (key, _) = take(OCTETS, rest)?;
    let (key, _) = take(SEQUENCE, key)?;
    let (version, rest) = take(INTEGER, key)?;
    let (secret, _) = take(OCTETS, rest)?;
    let version = wrap(INTEGER, &[version]);
    let secret = wrap(OCTETS, &[secret]);
    let name = wrap(CURVE, &[name]);
    Some(wrap(SEQUENCE, &[&version.0, &secret.0, &name.0]))
}

fn wrap(tag: u8, parts: &[&[u8]]) -> Wiped {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut item = Wiped(Vec::with_capacity(length + 2 + size_of::<usize>()));
    let bytes = length.to_be_bytes();
    let bytes = &bytes[length.leading_zeros() as usize / 8..];
    item.0.push(tag);
    if length > 0x7f {
        item.0.push(0x80 | bytes.len() as u8);
    }
    for part in [bytes].iter().chain(parts) {
        item.0.extend(*part);
    }
    item
}

/// The content of the item at the start of `bytes`, if it has this tag, and what
/// follows it.
fn take(tag: u8, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (found, rest) = bytes.split_first()?;
    let (&length, rest) = rest.split_first()?;
    let (length, rest) = match length {
        0..=0x7f => (length as usize, rest),
        0x81..=0x83 => {
            let (length, rest) = rest.split_at_checked(length as usize & 0x7f)?;
            let add = |sum, byte: &u8| sum << 8 | *byte as usize;
            (length.iter().fold(0, add), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(length).filter(|_| *found == tag)
}
