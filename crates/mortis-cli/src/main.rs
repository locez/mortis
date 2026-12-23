//! `mortis` command-line entry point.
//!
//! Owner: `cli` worker.

// Skeleton: remove once `cli` wires every item.
#![allow(dead_code)]

mod args;
mod probe;

use std::process::ExitCode;

fn main() -> ExitCode {
    match args::parse(std::env::args_os().skip(1)) {
        Ok(_command) => todo!("cli: build tokio runtime, wire Capabilities, run fetch"),
        Err(err) => {
            eprintln!("mortis: {err}");
            ExitCode::from(2)
        }
    }
}
