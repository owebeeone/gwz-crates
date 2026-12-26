use super::*;

/// The algorithm identifiers of certificates that OpenSSL made, tag and length included.
const NAMED: [(&str, Option<usize>); 14] = [
    ("300d06092a864886f70d0101040500", Some(32)),
    ("300d06092a864886f70d0101050500", Some(32)),
    ("300d06092a864886f70d01010b0500", Some(32)),
    ("300d06092a864886f70d01010c0500", Some(48)),
    ("300d06092a864886f70d01010d0500", Some(64)),
    ("300906072a8648ce3d0401", Some(32)),
    ("300a06082a8648ce3d040302", Some(32)),
    ("300a06082a8648ce3d040303", Some(48)),
    ("300a06082a8648ce3d040304", Some(64)),
    // RSA-PSS with SHA-256, with SHA-384, and with what it means by saying nothing.
    (
        "304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886\
         f70d010108300d06096086480165030402010500a203020120",
        Some(32),
    ),
    (
        "304106092a864886f70d01010a3034a00f300d06096086480165030402020500a11c301a06092a864886\
         f70d010108300d06096086480165030402020500a203020130",
        Some(48),
    ),
    ("300d06092a864886f70d01010a3000", Some(32)),
    // SHA-224, for which there is no rule here, and Ed25519, which has no such hash.
    ("300d06092a864886f70d01010e0500", None),
    ("300506032b6570", None),
];

fn bytes(hex: &str) -> Vec<u8> {
    let pairs = hex.as_bytes().chunks(2);
    let digits = pairs.map(|pair| std::str::from_utf8(pair).unwrap());
    digits
        .map(|two| u8::from_str_radix(two, 16).unwrap())
        .collect()
}

#[test]
fn a_connection_is_told_by_the_hash_that_its_certificate_is_signed_with() {
    for (named, length) in NAMED {
        // Something signed, which is not looked at, and a signature.
        let inner = [&[0x30, 1, 7][..], &bytes(named), &[3, 1, 0]].concat();
        let certificate = [&[0x30, inner.len() as u8][..], &inner].concat();
        let hash = match length {
            Some(32) => &SHA256,
            Some(48) => &SHA384,
            _ => &SHA512,
        };
        let expected = length.map(|_| {
            let hashed = digest(hash, &certificate);
            [b"tls-server-end-point:", hashed.as_ref()].concat()
        });
        assert_eq!(end_point(&certificate), expected, "{named}");
        // One that is cut off is no reason to fall over.
        for end in 0..certificate.len() {
            assert!(end_point(&certificate[..end]).is_none());
        }
    }
}
