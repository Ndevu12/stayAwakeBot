//! Answer, for each JSON request on standard input, the text saw writes for a moment, or the moment
//! the clock reads now with that text. Used to compare with `main`.

use std::io::{self, BufRead, Write};

use saw_platform::clock::now;
use saw_utils::local_time::{Now, iso_text};
use serde_json::{Value, json};

fn answer(request: &Value) -> Result<Value, String> {
    let moment = if request["now"].as_bool() == Some(true) {
        now().map_err(|error| error.to_string())?
    } else {
        Now {
            utc_microseconds: i128::from(request["utc"].as_i64().ok_or("utc")?),
            local_offset_seconds: request["offset"].as_i64().ok_or("offset")?,
        }
    };
    let utc = i64::try_from(moment.utc_microseconds).map_err(|error| error.to_string())?;
    Ok(json!({"utc": utc, "offset": moment.local_offset_seconds, "text": iso_text(&moment)}))
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        writeln!(out, "{}", answer(&request)?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
