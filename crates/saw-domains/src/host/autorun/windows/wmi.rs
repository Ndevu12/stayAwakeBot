//! Reads the WMI event consumers that run a command or a script.

use std::path::PathBuf;

use saw_platform::programs::locale_text::locale_text;
use saw_platform::programs::Asker;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;

use super::command_line::split_command;
use super::registry::place_text;
use crate::host::autorun::entry::{AutorunEntry, WINDOWS_WMI_CONSUMER};

const SUBSCRIPTIONS: &str = "WMI root\\subscription";

/// The PowerShell query that lists the command-line and active-script event consumers as JSON.
pub const WMI_QUERY: &str = concat!(
    "$c = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer ",
    "-ErrorAction Stop | ForEach-Object { [pscustomobject]@{kind='command'; name=$_.Name; ",
    "command=$_.CommandLineTemplate; executable=$_.ExecutablePath} }) + ",
    "@(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer ",
    "-ErrorAction Stop | ForEach-Object { [pscustomobject]@{kind='script'; name=$_.Name; ",
    "command=$_.ScriptFileName; script=$_.ScriptText} }); ConvertTo-Json -InputObject $c -Compress",
);

/// Give the first true field of an item as Python's `str` writes it, empty when none is. Takes the
/// item and the field names. Returns the text.
fn first_text(item: &Value, names: &[&str]) -> String {
    names
        .iter()
        .filter_map(|name| item.get(name))
        .find(Value::is_truthy)
        .map(|value| value.as_text_replacing_surrogates().unwrap_or_else(|| value.display_text()))
        .unwrap_or_default()
}

/// Read the WMI event consumers from the query's answer. Takes the programs to ask and the list the
/// subscriptions are added to when they cannot be read. Returns one entry per consumer.
pub fn wmi_entries(programs: &dyn Asker, unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let argv: Vec<String> = ["powershell", "-NoProfile", "-NonInteractive", "-Command", WMI_QUERY].iter().map(|word| word.to_string()).collect();
    let answered = programs.ask(&argv).filter(|finished| finished.succeeded());
    let Some(finished) = answered else {
        unread.push(SurrogateText::from(place_text(SUBSCRIPTIONS)));
        return Vec::new();
    };
    let stdout = locale_text(&finished.stdout);
    let listed = match loads(if stdout.is_empty() { "[]" } else { &stdout }) {
        Ok(listed) => listed,
        Err(_) => {
            unread.push(SurrogateText::from(place_text(SUBSCRIPTIONS)));
            return Vec::new();
        }
    };
    let items: Vec<Value> = match listed.as_list() {
        Some(items) => items.iter().collect(),
        None => vec![listed],
    };
    let mut found = Vec::new();
    for item in items {
        if item.as_map().is_none() {
            continue;
        }
        let name = first_text(&item, &["name"]);
        let command = first_text(&item, &["command", "executable"]);
        let script = first_text(&item, &["script"]);
        let mut entry = AutorunEntry::new(WINDOWS_WMI_CONSUMER, PathBuf::from(place_text(&format!("{SUBSCRIPTIONS}\\{name}"))));
        entry.argv = split_command(&command);
        entry.body = [command.as_str(), script.as_str()].iter().filter(|part| !part.is_empty()).copied().collect::<Vec<_>>().join("\n");
        entry.shell_lines = if command.is_empty() { Vec::new() } else { vec![command.clone()] };
        entry.argv_is_exact = false;
        entry.persistence = vec![SurrogateText::from("wmi-event")];
        entry.script = script;
        entry.notes = if item.get("kind").is_some_and(|kind| kind == Value::Text("script".to_string())) { "runs a script".to_string() } else { String::new() };
        found.push(entry);
    }
    found
}
