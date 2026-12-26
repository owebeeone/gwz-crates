//! Where a redirect of a list leads.

use std::num::NonZeroUsize;

use gwz_connect::{Failure, FailureKind};
use gwz_credentials::is_certain;
use gwz_git_url::{Kind, Platform, parse};

use crate::exchange::Target;

/// The most redirects that one list follows.
pub(crate) const MOST: usize = 5;

fn refused(text: &str) -> Failure {
    Failure::new(FailureKind::Protocol, text)
}

/// The target that `location` names, as the answer to a list of `from`. As Git has it,
/// the address must end as that list does, with `tail`; the rest is the new base.
pub(crate) fn follow(
    from: &Target,
    location: &str,
    tail: &str,
    limit: NonZeroUsize,
) -> Result<Target, Failure> {
    let scheme = from.key.scheme;
    let server = format!("{scheme}://{}", from.authority);
    let full = if location.contains("://") {
        location.to_owned()
    } else if location.starts_with("//") {
        format!("{scheme}:{location}")
    } else if location.starts_with('/') {
        format!("{server}{location}")
    } else {
        format!("{server}{}/info/{location}", from.base)
    };
    let full = full.split('#').next().unwrap_or_default();
    let base = full.strip_suffix(tail).ok_or_else(|| {
        refused("the server redirects to something that is no Git repository, such as a login page")
    })?;
    let unreadable =
        || refused("the server redirects to an address that can be read in more than one way");
    let (start, rest) = base.split_once("://").ok_or_else(unreadable)?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let address = parse(
        &format!("{start}://{authority}{}", without_dots(path)),
        Platform::Unix,
    );
    let secure = match address.kind() {
        Kind::Https => true,
        Kind::Http => false,
        _ => return Err(unreadable()),
    };
    if authority.contains(['@', '%', '\\', '?']) || !address.host().is_some_and(is_certain) {
        return Err(unreadable());
    }
    if scheme == "https" && !secure {
        let text = "the server redirects from https to http, which gwz does not follow";
        return Err(refused(text));
    }
    Target::new(&address, limit)
}

/// `path` without its `.` and `..` segments.
fn without_dots(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for part in path.split('/').skip(1) {
        match part {
            "." => {}
            ".." => drop(kept.pop()),
            part => kept.push(part),
        }
    }
    kept.iter().flat_map(|part| ["/", part]).collect()
}
