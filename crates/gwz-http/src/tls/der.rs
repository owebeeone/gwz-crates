//! Two things of a certificate that rustls does not tell: whether it is an authority's,
//! and whether it may be a server's.

/// The first element of `input`: its tag and what is in it. `input` moves past it.
fn next<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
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
fn inside(mut input: &[u8]) -> Option<&[u8]> {
    next(&mut input).map(|(_, content)| content)
}

/// The fields of what is signed, and whether it says which version it is. One that
/// does not is of version 1, and has no extensions.
fn fields(certificate: &[u8]) -> Option<(&[u8], bool)> {
    let fields = inside(inside(certificate)?)?;
    Some((fields, fields.first() == Some(&0xa0)))
}

/// What the extension `name` of a certificate of `fields` holds, if it has it.
fn extension<'a>(mut fields: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    while let Some((tag, field)) = next(&mut fields) {
        if tag != 0xa3 {
            continue;
        }
        let mut all = inside(field)?;
        while let Some((_, mut one)) = next(&mut all) {
            if next(&mut one)?.1 != name {
                continue;
            }
            // Whether it is critical may stand before what it holds.
            let (mut tag, mut value) = next(&mut one)?;
            if tag == 0x01 {
                (tag, value) = next(&mut one)?;
            }
            return (tag == 0x04).then(|| inside(value)).flatten();
        }
    }
    None
}

/// As OpenSSL decides it: its basic constraints say so, or it is of version 1, which
/// cannot say, and signs itself.
pub(super) fn authority(certificate: &[u8]) -> bool {
    let Some((fields, versioned)) = fields(certificate) else {
        return false;
    };
    if !versioned {
        let mut rest = fields;
        // The serial number and the algorithm come first.
        let mut all = std::iter::from_fn(|| next(&mut rest)).skip(2);
        let issuer = all.next();
        return issuer.is_some() && issuer == all.nth(1);
    }
    let constraints = extension(fields, &[0x55, 0x1d, 0x13]);
    let said = constraints.and_then(|mut inside| next(&mut inside));
    matches!(said, Some((0x01, value)) if value != [0])
}

/// Whether it names no purposes, or that of a server among them.
pub(super) fn for_servers(certificate: &[u8]) -> bool {
    const SERVER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
    let Some((fields, _)) = fields(certificate) else {
        return false;
    };
    let Some(mut purposes) = extension(fields, &[0x55, 0x1d, 0x25]) else {
        return true;
    };
    std::iter::from_fn(|| next(&mut purposes)).any(|(_, purpose)| purpose == SERVER)
}
