//! Stands in for `git credential fill`: it adds what it is asked to the file beside it
//! that ends in `.log`, and answers with the one that ends in `.reply`.

use std::io::{Read, Write};
use std::time::Duration;

fn main() {
    let beside = |ending| std::env::current_exe().unwrap().with_extension(ending);
    let mut given = String::new();
    std::io::stdin().read_to_string(&mut given).unwrap();
    let mut said: Vec<String> = std::env::args().skip(1).collect();
    said.extend(given.lines().map(str::to_owned));
    let mut log = std::fs::OpenOptions::new();
    let mut log = log.append(true).create(true).open(beside("log")).unwrap();
    writeln!(log, "{}", said.join(" ")).unwrap();
    match std::fs::read_to_string(beside("reply")) {
        // It may begin with the milliseconds that it takes.
        Ok(reply) => {
            let (first, rest) = reply.split_once('\n').unwrap_or_default();
            match first.parse() {
                Ok(time) => {
                    std::thread::sleep(Duration::from_millis(time));
                    print!("{rest}");
                }
                Err(_) => print!("{reply}"),
            }
        }
        Err(_) => std::process::exit(128),
    }
}
