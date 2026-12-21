//! Reads the features a command tree offers: the JSON documents its commands print and the options
//! a program that runs saw asks about by name.

use saw_model::documents::schema_versions::{command_of, FIX_ASK_DOCUMENT, FIX_ASK_SCHEMA_VERSION, SCHEMA_VERSION_OF_EACH_DOCUMENT};

use crate::arguments::Command;

/// Tell whether a word names JSON output. A progress choice of `jsonl` does not.
fn names_json(word: &str) -> bool {
    word.replace("jsonl", "").contains("json")
}

/// Tell whether a command can ask for JSON output, by an option's name, destination or choice, a
/// positional argument's destination or choice, or where its subcommand is stored.
fn asks_for_json(command: &Command) -> bool {
    command.options.iter().any(|option| names_json(option.dest) || option.names.iter().chain(option.choices).any(|word| names_json(word)))
        || command.positionals.iter().any(|positional| names_json(positional.dest) || positional.choices.iter().any(|word| names_json(word)))
        || names_json(command.subcommand_dest)
}

/// Find a command's subcommand by its name or an alias.
fn subcommand<'c>(command: &'c Command, name: &str) -> Option<&'c Command> {
    command.subcommands.iter().find(|sub| sub.is_named(name))
}

/// Tell whether a command takes an option by this name.
fn takes(command: Option<&Command>, option: &str) -> bool {
    command.is_some_and(|command| command.options.iter().any(|offered| offered.names.contains(&option)))
}

/// Tell whether the command that prints a document can print it as JSON, false when it is missing.
fn prints_json(root: &Command, document: &str) -> bool {
    command_of(document).iter().try_fold(root, |command, word| subcommand(command, word)).is_some_and(asks_for_json)
}

/// List the features of `govern`'s subcommands a program asks about by name.
fn govern_features(root: &Command) -> Vec<String> {
    let govern = subcommand(root, "govern");
    let sub = |name: &str| govern.and_then(|govern| subcommand(govern, name));
    let mut features: Vec<String> = Vec::new();
    let mut add = |names: &[&str]| features.extend(names.iter().map(|name| format!("govern.{name}")));
    if takes(sub("prepare"), "--progress") || takes(sub("apply"), "--progress") {
        add(&["progress.jsonl"]);
    }
    if sub("prepare").is_some() {
        add(&["decision", "held.decision", "passthrough", "conflicts", "status.held_details", "questions"]);
    }
    if takes(sub("prepare"), "--deadline") {
        add(&["deadline"]);
    }
    if sub("apply").is_some() {
        add(&["apply.outcome", "lock"]);
    }
    if takes(sub("apply"), "--expect") {
        add(&["apply.expect"]);
    }
    if sub("classify").is_some() {
        add(&["classify", "classify.run_with"]);
    }
    if takes(sub("classify"), "--serve") {
        add(&["classify.serve"]);
    }
    for name in ["verdict", "restore", "trust"] {
        if sub(name).is_some() {
            add(&[name]);
        }
    }
    features
}

/// List each JSON document a command tree prints with its schema version, and the features it
/// offers, in the order `saw capabilities` lists them.
pub fn documents_and_features(root: &Command) -> (Vec<(String, u32)>, Vec<String>) {
    let mut documents: Vec<(String, u32)> = SCHEMA_VERSION_OF_EACH_DOCUMENT
        .iter()
        .filter(|(document, _)| prints_json(root, document))
        .map(|(document, version)| (document.to_string(), *version))
        .collect();
    let mut features: Vec<String> = documents.iter().map(|(document, _)| format!("{}.json", command_of(document).join("."))).collect();
    let top = |name: &str| subcommand(root, name);
    if ["scan", "audit", "fix"].iter().any(|name| takes(top(name), "--progress")) {
        features.push("progress.jsonl".into());
    }
    if takes(top("fix"), "--ask") {
        documents.push((FIX_ASK_DOCUMENT.into(), FIX_ASK_SCHEMA_VERSION));
        features.push("fix.ask.json".into());
    }
    if root.subcommands.iter().any(|command| takes(Some(command), "--stream")) {
        features.push("stream".into());
    }
    if takes(top("scan"), "--progress") {
        features.push("scan.plan".into());
    }
    if takes(top("scan"), "--deadline") {
        features.push("scan.deadline".into());
    }
    features.extend(govern_features(root));
    features.extend(["serve", "mcp"].into_iter().filter(|name| top(name).is_some()).map(String::from));
    (documents, features)
}
