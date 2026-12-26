//! Answers one request per input line about the questions `saw fix` puts: whether a file's bytes are withheld,
//! and what a terminal or a program is shown for each question kind and what the typed answer comes to.

use std::io::{self, BufRead, Cursor, Write};

use saw_cli::commands::fix::json_questions::JsonQuestions;
use saw_cli::commands::fix::question_render::content_withheld;
use saw_cli::commands::fix::terminal_questions::TerminalQuestions;
use saw_model::fix_report::questions::{Answer, ArrivedFile, DeliveryQuestion, DependencyQuestion, Question, Resolver, UncertainItem};
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value, json};

fn text(value: &Value, name: &str) -> String {
    value[name].as_str().unwrap_or_default().to_string()
}

fn texts(value: &Value, name: &str) -> Vec<String> {
    value[name].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

fn item(value: &Value) -> UncertainItem {
    let restore = value["restore_candidate"].as_array().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), pair[1].as_str().unwrap_or_default().to_string()));
    UncertainItem {
        path: text(value, "path").into(),
        category: text(value, "category"),
        signature_id: text(value, "signature_id"),
        description: text(value, "description"),
        preview: value["preview"].as_array().into_iter().flatten().filter_map(Value::as_u64).map(|byte| byte as u8).collect(),
        introduced_by: text(value, "introduced_by"),
        arrived_with_removed: texts(value, "arrived_with_removed"),
        confirmed: value["confirmed"].as_bool().unwrap_or(false),
        restore_candidate: restore,
        restore_source: text(value, "restore_source"),
        keep_content: value["keep_content"].as_bool().unwrap_or(false),
        origin_unread: value["origin_unread"].as_bool().unwrap_or(false),
        commit: text(value, "commit"),
        restore_commit: text(value, "restore_commit"),
    }
}

fn question(request: &Value) -> Question {
    let asked = &request["question"];
    match request["kind"].as_str() {
        Some("file") => Question::Finding(item(asked)),
        Some("delivery") => Question::Delivery(DeliveryQuestion {
            commit: text(asked, "commit"),
            date: SurrogateText::from(text(asked, "date")),
            subject: SurrogateText::from(text(asked, "subject")),
            removing: texts(asked, "removing").into_iter().map(SurrogateText::from).collect(),
            files: asked["files"].as_array().into_iter().flatten().map(|pair| ArrivedFile { path: SurrogateText::from(pair[0].as_str().unwrap_or_default()), blob: pair[1].as_str().unwrap_or_default().to_string() }).collect(),
            changed: texts(asked, "changed"),
            recorded: asked["recorded"].as_bool().unwrap_or(false),
            known_as: texts(asked, "known_as"),
            named_by: asked["named_by"].as_array().into_iter().flatten().map(|pair| (SurrogateText::from(pair[0].as_str().unwrap_or_default()), pair[1].as_u64().unwrap_or(0) as usize)).collect(),
        }),
        _ => Question::Dependency(DependencyQuestion {
            name: text(asked, "name"),
            versions: texts(asked, "versions"),
            declared_in: texts(asked, "declared_in"),
            proposed: asked["proposed"].as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), pair[1].as_str().unwrap_or_default().to_string())).collect(),
        }),
    }
}

fn answered(answer: Answer) -> Value {
    match answer {
        Answer::Finding(resolution) => json!({"action": resolution.action, "restore": resolution.restore.map(|(mode, blob)| vec![mode, blob]), "supply": resolution.supply}),
        Answer::Delivery(given) => json!({"action": given.action, "chosen": given.chosen}),
        Answer::Dependency(given) => json!({"action": given.action}),
    }
}

fn reply(request: &Value) -> Value {
    if request["op"] == "withheld" {
        return json!(content_withheld(&item(&request["question"])));
    }
    let typed = Cursor::new(text(request, "typed").into_bytes());
    let mut said = Vec::new();
    let answer = if request["op"] == "jsonl" { JsonQuestions::new(typed, &mut said).resolve(&question(request)) } else { TerminalQuestions::new(typed, &mut said).resolve(&question(request)) };
    json!({"said": String::from_utf8_lossy(&said), "answer": answered(answer)})
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        writeln!(out, "{}", reply(&request)).expect("stdout is writable");
    }
}
