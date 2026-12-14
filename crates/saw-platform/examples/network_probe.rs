//! Answer proxy and request questions given as JSON lines, the proxy chosen from given variables or,
//! for `process_proxy`, from this process's own environment. Used to compare with `main`.

use std::io::{self, BufRead};
use std::time::Duration;

use saw_platform::env::process_environment;
use saw_platform::network::{self, proxy, NetworkError, Request};
use serde_json::{json, Value};

fn pairs(value: &Value) -> Vec<(String, String)> {
    value.as_array().into_iter().flatten().filter_map(|p| Some((p[0].as_str()?.to_string(), p[1].as_str()?.to_string()))).collect()
}

fn main() -> Result<(), String> {
    for line in io::stdin().lock().lines() {
        let case: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let env = pairs(&case["env"]);
        let answer = match case["ask_about"].as_str().unwrap_or("") {
            "proxy" => match proxy::proxy_for(case["host"].as_str().unwrap_or(""), &env) {
                Ok(None) => Value::Null,
                Ok(Some(p)) => json!([p.hostport, p.authorization]),
                Err(_) => json!({"error": true}),
            },
            "process_proxy" => {
                let host = case["host"].as_str().unwrap_or("");
                match proxy::proxy_environment(host, &process_environment()).and_then(|text| proxy::proxy_for(host, &text)) {
                    Ok(None) => Value::Null,
                    Ok(Some(p)) => json!([p.hostport, p.authorization]),
                    Err(_) => json!({"error": true}),
                }
            }
            _ => {
                let request = Request {
                    method: "GET".into(),
                    url: case["url"].as_str().unwrap_or("").into(),
                    headers: pairs(&case["headers"]),
                    timeout: Duration::from_secs(5),
                    ..Request::default()
                };
                let os_env: Vec<(std::ffi::OsString, std::ffi::OsString)> = env.iter().map(|(name, value)| (name.into(), value.into())).collect();
                match network::fetch(&request, &os_env) {
                    Ok(r) => json!({"status": r.status}),
                    Err(NetworkError::Failed { code, .. }) => json!({"error": "failed", "code": code}),
                    Err(NetworkError::NotHttps) => json!({"error": "NotHttps"}),
                    Err(other) => json!({"error": other.to_string()}),
                }
            }
        };
        println!("{answer}");
    }
    Ok(())
}
