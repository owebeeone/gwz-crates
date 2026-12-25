//! Which helpers ran, from the event lines of Git's `trace2`. Only the events
//! of the first Git to write count; a helper that runs `git` adds its own.

use crate::HelperError;

/// The helpers one `git credential fill` started.
pub(crate) struct Trace {
    /// Each helper's number, its name where it can be told, and its exit code
    /// once it has ended.
    helpers: Vec<(i32, Option<String>, Option<i32>)>,
}

impl Trace {
    /// Why a Git that ran these helpers has no answer.
    pub(crate) fn error(self) -> HelperError {
        if self.helpers.is_empty() {
            return HelperError::NoneConfigured;
        }
        let failed = |(_, _, code): &(i32, _, Option<i32>)| code.is_some_and(|code| code != 0);
        match self.helpers.into_iter().find(failed) {
            Some((_, helper, code)) => HelperError::Failed { helper, code },
            None => HelperError::Declined,
        }
    }
}

/// Whether Git refused a value with a carriage return in it, as newer ones do
/// when a helper leaves more on a line than one CR LF.
pub(crate) fn refused_return(output: &[u8]) -> bool {
    const SAID: &[u8] = b"contains carriage return";
    output.windows(SAID.len()).any(|window| window == SAID)
}

/// The trace in `output`, or `None` if Git wrote none.
pub(crate) fn read(output: &[u8]) -> Option<Trace> {
    let mut session = None;
    let mut helpers: Vec<(i32, Option<String>, Option<i32>)> = Vec::new();
    for line in output.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        if !line.starts_with("{\"event\":") {
            continue;
        }
        let Some(sid) = field(line, "sid") else {
            continue;
        };
        if *session.get_or_insert(sid) != sid {
            continue;
        }
        let number = |key| field(line, key).and_then(|text| text.parse::<i32>().ok());
        let Some(child) = number("child_id") else {
            continue;
        };
        match field(line, "event") {
            Some("child_start") => {
                let command = field(line, "argv").map(name);
                helpers.push((child, command.flatten(), None));
            }
            Some("child_exit") => {
                if let Some(helper) = helpers.iter_mut().find(|helper| helper.0 == child) {
                    helper.2 = number("code");
                }
            }
            _ => {}
        }
    }
    session.map(|_| Trace { helpers })
}

/// The value of `key` in one JSON line: a string's content as written, a number,
/// or the first string of an array. Every quote inside a string is escaped, so
/// the key's own text is found only where it is a key.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let after = &line[line.find(&format!("\"{key}\":"))? + key.len() + 3..];
    let after = after.strip_prefix('[').unwrap_or(after);
    let Some(text) = after.strip_prefix('"') else {
        return after.split([',', '}']).next();
    };
    let mut escaped = false;
    let end = text.find(|c| {
        let ends = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        ends
    })?;
    Some(&text[..end])
}

/// What to call the helper that `command` runs: the `x` of
/// `git credential-x`, or the program's file name. A helper written as shell
/// text can hold a password, so nothing but such a name is taken from it.
fn name(command: &str) -> Option<String> {
    let command = command.strip_prefix("git credential-").unwrap_or(command);
    // The command is as JSON wrote it, so a double quote has a backslash.
    let quoted = command
        .strip_prefix('\'')
        .or_else(|| command.strip_prefix("\\\""));
    let program = match quoted {
        Some(rest) => rest.split(['\'', '"']).next()?.trim_end_matches('\\'),
        None => command.split(' ').next()?,
    };
    let file = program.rsplit(['/', '\\']).next()?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "._- ".contains(c);
    (!file.is_empty() && file.chars().all(plain)).then(|| file.to_owned())
}
