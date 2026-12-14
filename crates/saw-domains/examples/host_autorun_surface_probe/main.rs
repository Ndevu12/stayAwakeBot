//! Answer questions about the autorun surface, the Windows surfaces and the coverage check, given as
//! JSON lines. Used to compare with `main`.

mod entries;
mod git_hooks;
mod surface;
mod windows;

use std::io::{self, BufRead};

use serde_json::{json, Value};

fn answer(request: &Value) -> Value {
    let ask = request["ask"].as_str().unwrap_or("");
    windows::answer(ask, request)
        .or_else(|| git_hooks::answer(ask, request))
        .or_else(|| surface::answer(ask, request))
        .unwrap_or_else(|| json!({"error": format!("unknown ask {ask}")}))
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        println!("{}", answer(&request));
    }
}
