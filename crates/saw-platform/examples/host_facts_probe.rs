//! Read one JSON request and print how saw-platform answers it: who holds a denial at each path,
//! what `lsattr` output says, or this host's name and login name. Used to compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use saw_platform::env::Environment;
use saw_platform::host_denial::{Holder, held_by, held_by_us, lsattr_says_immutable};
use saw_platform::host_names::{host_name, login_name};
use serde_json::{Value, json};

fn holder_name(holder: Option<Holder>) -> Value {
    match holder {
        Some(Holder::Root) => json!("root"),
        Some(Holder::Operator) => json!("self"),
        Some(Holder::Other) => json!("other"),
        None => Value::Null,
    }
}

fn main() {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).expect("the request is read");
    let request: Value = serde_json::from_str(&text).expect("the request is JSON");
    let variables: BTreeMap<String, String> = request["environment"].as_object().map(|entries| entries.iter().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect()).unwrap_or_default();
    let env = Environment::from_variables(variables);
    let answer = match request["action"].as_str() {
        Some("held_by") => json!(request["paths"].as_array().into_iter().flatten().map(|path| {
            let path = Path::new(path.as_str().unwrap_or_default());
            json!([holder_name(held_by(path, &env)), held_by_us(path, &env)])
        }).collect::<Vec<_>>()),
        Some("lsattr") => json!(request["outputs"].as_array().into_iter().flatten().map(|case| {
            lsattr_says_immutable(case[0].as_i64().map(|code| code as i32), case[1].as_str().unwrap_or_default())
        }).collect::<Vec<_>>()),
        _ => json!({"host_name": host_name().map(|name| name.code_points()), "login_name": login_name(&env).map(|name| name.with_surrogates_replaced())}),
    };
    println!("{answer}");
}
