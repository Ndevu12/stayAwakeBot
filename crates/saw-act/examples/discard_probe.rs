//! Close the pull requests a repository's fix branches head against scripted GitHub answers, given in
//! JSON lines, and answer with every request it would send and the line it says.

use std::cell::RefCell;
use std::io::{self, BufRead};

use saw_act::pull_request::close_fix_pull_requests;
use saw_platform::network::{NetworkError, Request, Response};
use serde_json::{Value, json};

fn answer(value: &Value) -> Value {
    let answers: Vec<(u16, String)> = value["answers"].as_array().into_iter().flatten().map(|it| (it[0].as_u64().unwrap() as u16, it[1].as_str().unwrap().to_string())).collect();
    let sent = RefCell::new(Vec::new());
    let fetch = |request: &Request| -> Result<Response, NetworkError> {
        let mut sent = sent.borrow_mut();
        let (status, body) = answers.get(sent.len()).cloned().unwrap_or((404, "{}".into()));
        let headers: Vec<Value> = request.headers.iter().map(|(name, value)| json!([name.to_lowercase(), value])).collect();
        let body_sent = request.body.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        sent.push(json!({"method": request.method, "url": request.url, "headers": headers, "body": body_sent}));
        Ok(Response { status, headers: Vec::new(), body: body.into_bytes() })
    };
    let heads: Option<Vec<String>> = value["heads"].as_array().map(|heads| heads.iter().map(|head| head.as_str().unwrap().to_string()).collect());
    let result = close_fix_pull_requests(&fetch, value["slug"].as_str().unwrap(), heads.as_deref(), value["token"].as_str());
    json!({"requests": sent.into_inner(), "result": result.line})
}

fn main() {
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", answer(&request));
    }
}
