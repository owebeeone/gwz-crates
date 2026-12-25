//! A credential helper for the tests: `credential-actor LOG MODE ACTION`. It
//! adds the action and what it was given to LOG, then does what MODE says.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

#[allow(
    clippy::zombie_processes,
    reason = "the child is to outlive this program"
)]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [log, mode, action] = arguments.as_slice() else {
        std::process::exit(64);
    };
    let (mode, value) = mode.split_once(':').unwrap_or((mode, ""));
    if mode == "stay" {
        sleep(Duration::from_millis(1500));
        std::fs::write(log, "alive").unwrap();
        return;
    }
    let mut given = String::new();
    std::io::stdin().read_to_string(&mut given).unwrap();
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .open(log)
        .unwrap();
    writeln!(file, "{action} {}", given.trim_end().replace('\n', " ")).unwrap();
    // `~` stands for a carriage return and `+` for a space.
    let password = value.replace('~', "\r").replace('+', " ");
    match mode {
        "answer" => print!("username=u\npassword={password}\n"),
        "crlf" => print!("username=u\r\npassword={password}\r\n"),
        "user" => println!("username=u"),
        "nothing" => {}
        "quit" => println!("quit=1"),
        "bytes" => std::io::stdout()
            .write_all(b"username=u\npassword=\xff\n")
            .unwrap(),
        "fail" => {
            eprintln!("helper-says-NOT-A-SECRET");
            std::process::exit(value.parse().unwrap());
        }
        "hang" => {
            sleep(Duration::from_millis(2500));
            std::fs::write(format!("{log}.alive"), "alive").unwrap();
        }
        "spawn" => {
            Command::new(std::env::current_exe().unwrap())
                .args([&format!("{log}.alive"), "stay", "-"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            println!("username=u\npassword=p");
        }
        _ => std::process::exit(64),
    }
}
