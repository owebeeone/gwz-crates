//! The program the tests start. Its first argument names the part it plays.

mod parts;

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, exit};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use gwz_connect::{CallContext, Cancel};
use gwz_process::{ProcessError, Program, Terminal};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        // Copies its input to its output.
        ["copy"] => {
            io::copy(&mut io::stdin(), &mut io::stdout()).unwrap();
        }
        // Echoes its input as gwz's core would, and does as `end` says when that ends.
        ["partner", end, file] => {
            let mut word = [0; 5];
            while io::stdin().read_exact(&mut word).is_ok() {
                io::stdout().write_all(&word).unwrap();
                io::stdout().flush().unwrap();
            }
            if end == "deaf" {
                hold(file);
            }
            fs::write(file, "").unwrap();
        }
        ["save", file] => {
            let mut file = File::create(file).unwrap();
            io::copy(&mut io::stdin(), &mut file).unwrap();
        }
        ["fail", code] => {
            print!("out");
            eprint!("err");
            exit(code.parse().unwrap());
        }
        // Signs its input, as far as `git` can tell.
        ["sign"] => {
            io::copy(&mut io::stdin(), &mut io::sink()).unwrap();
            println!("-----BEGIN PGP SIGNATURE-----\n-----END PGP SIGNATURE-----");
            eprintln!("\n[GNUPG:] SIG_CREATED ");
        }
        ["where"] => {
            println!("{}", std::env::current_dir().unwrap().display());
            print!("{}", std::env::var("GWZ_TEST").unwrap());
        }
        ["args", ref rest @ ..] => print!("{}", rest.join("\n")),
        ["write", size] => write_both(size.parse().unwrap()),
        ["hold", file] => hold(file),
        // Starts a `hold`, then holds a file of its own.
        ["tree", directory] => {
            start_hold(directory);
            hold(&format!("{directory}/child"));
        }
        // Starts a `hold` that keeps the output open, then ends.
        ["leave", directory, code] => {
            start_hold(directory);
            print!("done");
            io::stdout().flush().unwrap();
            exit(code.parse().unwrap());
        }
        // Starts a `spill`, then ends while the output is full.
        ["flood", directory] => {
            start("spill", directory);
            exit(0);
        }
        ["spill", file] => {
            thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| spill(file));
                }
            });
            hold(file);
        }
        // Leaves the group it was started in, then is a `tree`.
        ["away", to, directory] => {
            parts::leave_group(to);
            start_hold(directory);
            hold(&format!("{directory}/child"));
        }
        // Takes a moment to end after Ctrl-C.
        ["tidy", directory] => {
            let cancel = Cancel::new();
            parts::cancel_on_ctrl_c(&cancel);
            fs::write(format!("{directory}/asked"), "").unwrap();
            while !cancel.is_cancelled() {
                sleep(Duration::from_millis(5));
            }
            sleep(Duration::from_millis(100));
            fs::write(format!("{directory}/tidied"), "").unwrap();
        }
        ["ask", directory] => parts::ask(directory),
        ["terminal?"] => print!("{}", parts::has_terminal()),
        ["handle?", handle] => print!("{}", parts::is_open(handle)),
        ["shell", go, ref job @ ..] => parts::shell(go, job),
        ["gwz", kind, seconds, report, ref command @ ..] => gwz(kind, seconds, report, command),
        _ => panic!("unknown part"),
    }
}

fn write_both(size: usize) {
    let line = [b'x'; 1000];
    for _ in 0..size / line.len() {
        io::stdout().write_all(&line).unwrap();
        io::stderr().write_all(&line).unwrap();
    }
}

/// Holds a lock on `file` until it is asked to stop, or for a minute. The
/// system drops the lock when the process ends.
fn hold(file: &str) {
    parts::ignore_polite_signals();
    let held = File::create(file).unwrap();
    held.lock().unwrap();
    fs::write(format!("{file}.ready"), "").unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end && !Path::new(&format!("{file}.stop")).exists() {
        sleep(Duration::from_millis(20));
    }
}

/// Keeps the output full until nobody reads it. Pieces of just this size leave
/// no room in a pipe of Windows, which otherwise stays a little below full.
fn spill(file: &str) {
    let (mut output, mut told) = (parts::output_that_never_waits(), false);
    loop {
        match output.write(&[b'x'; 4096]) {
            Err(error) if error.kind() != ErrorKind::WouldBlock => return,
            // It is full. Windows calls it a success to write nothing.
            Err(_) | Ok(0) if !told => {
                fs::write(format!("{file}.ready"), "").unwrap();
                told = true;
            }
            _ => {}
        }
    }
}

fn start_hold(directory: &str) {
    start("hold", directory);
}

#[expect(clippy::zombie_processes, reason = "it is to live on")]
fn start(part: &str, directory: &str) {
    let file = format!("{directory}/grandchild");
    let me = std::env::current_exe().unwrap();
    Command::new(me).args([part, &file]).spawn().unwrap();
    while !Path::new(&format!("{file}.ready")).exists() {
        sleep(Duration::from_millis(5));
    }
}

/// Stands for gwz: runs `command` and writes the result to `report`.
fn gwz(kind: &str, seconds: &str, report: &str, command: &[&str]) {
    let cancel = Cancel::new();
    if kind == "deaf" {
        // As if its handler ran only after the program had ended.
        parts::cancel_on_ctrl_c(&Cancel::new());
    } else {
        parts::cancel_on_ctrl_c(&cancel);
    }
    let end = Instant::now() + Duration::from_secs(seconds.parse().unwrap());
    let call = CallContext::new(cancel, Some(end));
    let program = Program::new(command[0]).args(&command[1..]);
    let result = match kind {
        "quiet" => program.run(&call, 10_000),
        _ => program.run_on_terminal(&call, 10_000, &mut Terminal::default()),
    };
    let text = match result {
        Ok(output) => format!(
            "ended {:?} [{}] [{}]",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        ),
        Err(ProcessError::Stopped(failure)) => format!("{:?}: {failure}", failure.kind()),
        Err(error) => error.to_string(),
    };
    let cancelled = call.cancel().is_cancelled();
    let half = format!("{report}.half");
    fs::write(
        &half,
        format!("{text} cancelled={cancelled} echo={}", parts::echoes()),
    )
    .unwrap();
    fs::rename(half, report).unwrap();
}

/// Reads one line, byte by byte, from a terminal.
fn read_line(mut from: impl Read) -> String {
    let (mut line, mut byte) = (Vec::new(), [0]);
    // Unlike `read` it goes on after an interruption, as by Ctrl-Z on macOS.
    while from.read_exact(&mut byte).is_ok() && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    String::from_utf8(line).unwrap().trim_end().to_owned()
}
