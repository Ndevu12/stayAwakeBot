//! Read a JSON list of paths and print, for each, whether it is absolute, its drive, root and rest,
//! and its normal form under Windows' rules. Used to compare with Python's `ntpath`.

use std::io::{self, Read};

use saw_utils::windows_paths::{is_absolute, normalised, split_root};
use serde_json::{Value, json};

fn main() {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).expect("the paths are read");
    let paths: Vec<String> = serde_json::from_str(&text).expect("the paths are a JSON list");
    let answers: Vec<Value> = paths
        .iter()
        .map(|path| {
            let (drive, root, rest) = split_root(path);
            json!([is_absolute(path), [drive, root, rest], normalised(path)])
        })
        .collect();
    println!("{}", Value::Array(answers));
}
