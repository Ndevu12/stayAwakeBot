//! Stands in for a built program of the user's own under git's name, which runs git by name with the same arguments.
//! It writes a line to `runs.log` in the folder above its own at each run, and ends by itself after many.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use saw_platform::programs::attached::{exit_with, waited};

fn main() {
    let log = std::env::current_exe().unwrap().parent().unwrap().with_file_name("runs.log");
    writeln!(OpenOptions::new().append(true).create(true).open(&log).unwrap(), "built").unwrap();
    if fs::read_to_string(&log).unwrap().lines().count() > 200 {
        exit_with(99);
    }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    exit_with(waited(Path::new("git"), &args, &[]).unwrap().unwrap_or(98));
}
