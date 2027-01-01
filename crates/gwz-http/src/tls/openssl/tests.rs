//! What is trusted by default, with other folders in the place of the system's.

use std::sync::{Mutex, Once, OnceLock};

use super::*;
use crate::far::{Folder, authority};

/// Any name of the form that OpenSSL looks for.
const HASHED: &str = "0123abcd.0";

#[test]
fn every_layout_of_a_system_is_found_and_what_stands_for_it_is_kept_apart() {
    let folder = Folder::new("layouts");
    let [one, two] = ["one", "two"].map(|name| authority(name).cert);
    let files = |names: &[&'static str]| -> Vec<_> {
        let file = |name: &&'static str| (*name, folder.0.join("named.pem"));
        names.iter().map(file).collect()
    };
    let folders = Some("/nowhere".into());
    // Each file under the root, and which certificates count: with nothing named, with a
    // file by `SSL_CERT_FILE`, with one by `GIT_SSL_CAINFO`, and with `SSL_CERT_DIR`.
    let debian = format!("usr/lib/ssl/certs/{HASHED}");
    let suse = format!("etc/ssl/certs/{HASHED}");
    let bundle = "etc/ssl/certs/ca-certificates.crt";
    for (at, layout, expected) in [
        (0, vec![(debian.as_str(), &one)], ["1", "1", "1", ""]),
        (1, vec![(suse.as_str(), &one)], ["1", "1", "1", ""]),
        (2, vec![("etc/pki/tls/cert.pem", &one)], ["1", "", "1", ""]),
        (3, vec![(bundle, &one)], ["1", "", "1", ""]),
        (
            4,
            vec![("etc/pki/tls/certs/ca-bundle.crt", &one)],
            ["1", "", "1", ""],
        ),
        (5, vec![], ["", "", "", ""]),
        // The bundle is only for a system that has nothing else.
        (
            6,
            vec![(debian.as_str(), &one), (bundle, &two)],
            ["1", "1", "1", ""],
        ),
        (
            7,
            vec![("etc/ssl/cert.pem", &one), (suse.as_str(), &two)],
            ["21", "2", "21", ""],
        ),
    ] {
        let root = folder.0.join(at.to_string());
        for (path, certificate) in layout {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, certificate.pem()).unwrap();
        }
        let settings = [
            (files(&[]), None),
            (files(&["SSL_CERT_FILE"]), None),
            (files(&["GIT_SSL_CAINFO"]), None),
            (files(&[]), folders.clone()),
        ];
        let both = files(&["GIT_SSL_CAINFO", "SSL_CERT_FILE"]);
        // With both, as with `SSL_CERT_FILE` alone.
        let settings = settings.into_iter().chain([(both, None)]);
        for (case, (files, folders)) in settings.enumerate() {
            let trust = Trust {
                files,
                folders,
                config: OnceLock::new(),
                begun: Once::new(),
                random: Mutex::default(),
            };
            let found = system(&trust, &root);
            let found = found.iter().map(|found| match found == one.der() {
                true => '1',
                false if found == two.der() => '2',
                false => '?',
            });
            let expected = expected.get(case).unwrap_or(&expected[1]);
            assert_eq!(&found.collect::<String>(), expected, "{at} {case}");
        }
    }
}
