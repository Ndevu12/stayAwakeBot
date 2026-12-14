//! Read one object transfer as JSON and print why it did not carry every object, empty when it
//! did. Used to compare with `main`.

use std::io::{self, Read};
use std::path::PathBuf;

use saw_git::transfer::{Carry, adopt_objects};
use saw_git::{self as git, Folders, Git};
use saw_platform::sandbox::scratch::Scratch;

fn main() -> Result<(), String> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).map_err(|e| e.to_string())?;
    let case: serde_json::Value = serde_json::from_str(&input).map_err(|e| e.to_string())?;
    let path = |key: &str| PathBuf::from(case[key].as_str().unwrap_or_default());
    let ids = |key: &str| -> Vec<String> { case[key].as_array().into_iter().flatten().filter_map(|id| id.as_str().map(String::from)).collect() };
    let room = path("room");
    let folders = Folders { empty_hooks: room.join("hooks"), neutral: room.join("neutral") };
    for folder in [&folders.empty_hooks, &folders.neutral, &room.join("temp")] {
        std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    }
    let git = Git::new(folders, saw_platform::env::Environment::from_process().os_variables().clone());
    let scratch = Scratch::new(room.join("temp"), room.join("kept"));
    let (into, from) = (path("into"), path("from"));
    git::own(&from);
    let (tips, staged, known) = (ids("tips"), ids("staged"), ids("known"));
    let carry = Carry { into: &into, from: &from, tips: &tips, staged: &staged, known: &known };
    let why = adopt_objects(&git, &scratch, &carry).err().unwrap_or_default();
    scratch.release();
    println!("{}", serde_json::json!({"why": why}));
    Ok(())
}
