//! `qoima-sim`: see [`qoima_sim::USAGE`].

use std::io::IsTerminal;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut io = qoima_sim::Io::new(&mut input, &mut out, tty);
    if let Err(e) = qoima_sim::run(&args, &mut io) {
        eprintln!("qoima-sim: {e}");
        std::process::exit(1);
    }
}
