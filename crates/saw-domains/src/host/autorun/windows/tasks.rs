//! Reads the scheduled tasks' definitions: each action that runs a program, the triggers that start
//! it, and whether it is hidden from the Task Scheduler list.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use roxmltree::{Document, Node, NodeType, ParsingOptions};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::command_line::split_command;
use super::startup::{regular_bytes, windows_folder};
use super::text::{stripped, windows_text};
use super::MAX_READ;
use crate::host::autorun::entry::{path_key, AutorunEntry, WINDOWS_SCHEDULED_TASK};
use crate::host::autorun::name_order::text_order;

const TASK_NAMESPACE: &str = "{http://schemas.microsoft.com/windows/2004/02/mit/task}";
const TRIGGERS: [(&str, &str); 8] = [
    ("LogonTrigger", "at-logon"),
    ("BootTrigger", "at-boot"),
    ("TimeTrigger", "scheduled"),
    ("CalendarTrigger", "scheduled"),
    ("EventTrigger", "event-triggered"),
    ("RegistrationTrigger", "at-registration"),
    ("IdleTrigger", "when-idle"),
    ("SessionStateChangeTrigger", "at-session-change"),
];

/// One task definition, read: its program actions as (command, arguments), its triggers in the
/// order first met, and whether it is hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDefinition {
    pub actions: Vec<(String, String)>,
    pub triggers: Vec<String>,
    pub hidden: bool,
}

/// Give the folder Windows keeps scheduled task definitions in, each variable read in the operating
/// system's form. Takes the environment. Returns it, or none without a system root.
pub fn tasks_folder(env: &Environment) -> Option<PathBuf> {
    let root = ["SystemRoot", "SYSTEMROOT", "windir"].iter().find_map(|name| env.path(name))?;
    Some(windows_folder(root.as_os_str(), "System32/Tasks"))
}

/// Name an element as ElementTree does: `{namespace}name`, or the bare name outside a namespace.
fn tag_of(node: Node<'_, '_>) -> String {
    match node.tag_name().namespace() {
        Some(namespace) if !namespace.is_empty() => format!("{{{namespace}}}{}", node.tag_name().name()),
        _ => node.tag_name().name().to_string(),
    }
}

/// Give an element's text as ElementTree's `.text` holds it: the character data before its first
/// child element, comments and processing instructions left out.
fn leading_text(node: Node<'_, '_>) -> String {
    let mut text = String::new();
    for child in node.children() {
        match child.node_type() {
            NodeType::Element => break,
            NodeType::Text => text.push_str(child.text().unwrap_or("")),
            _ => {}
        }
    }
    text
}

fn child_named<'a, 'i>(node: Node<'a, 'i>, tag: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|child| child.is_element() && tag_of(*child) == tag)
}

/// Remove one XML declaration at the very start, with the white space before it.
fn without_declaration(text: &str) -> &str {
    let trimmed = text.trim_start_matches(saw_utils::characters::is_space);
    if let Some(rest) = trimmed.strip_prefix("<?xml")
        && let Some(end) = rest.find('>')
        && rest[..end].ends_with('?')
    {
        return &rest[end + 1..];
    }
    text
}

/// Read one task definition. Takes its bytes. Returns it, or None for anything else.
pub fn parse_task(raw: &[u8]) -> Option<TaskDefinition> {
    let decoded = windows_text(raw);
    let document = Document::parse_with_options(without_declaration(&decoded), ParsingOptions { allow_dtd: true, ..ParsingOptions::default() }).ok()?;
    let root = document.root_element();
    let root_tag = tag_of(root);
    if !root_tag.ends_with("Task") {
        return None;
    }
    let namespace = if root_tag.starts_with(TASK_NAMESPACE) { TASK_NAMESPACE } else { "" };
    let mut actions = Vec::new();
    for exec in root.descendants().filter(|node| node.is_element() && tag_of(*node) == format!("{namespace}Exec")) {
        let field = |name: &str| child_named(exec, &format!("{namespace}{name}")).map(leading_text).unwrap_or_default();
        let command = stripped(&field("Command")).to_string();
        if !command.is_empty() {
            actions.push((command, stripped(&field("Arguments")).to_string()));
        }
    }
    let mut triggers: Vec<String> = Vec::new();
    for node in root.descendants().filter(|node| node.is_element()) {
        let tag = tag_of(node);
        let name = if !namespace.is_empty() && tag.starts_with(namespace) { &tag[namespace.len()..] } else { tag.as_str() };
        if let Some((_, trigger)) = TRIGGERS.iter().find(|(known, _)| *known == name)
            && !triggers.iter().any(|seen| seen == trigger)
        {
            triggers.push(trigger.to_string());
        }
    }
    let settings = format!("{namespace}Settings");
    let hidden_tag = format!("{namespace}Hidden");
    let hidden = root
        .children()
        .filter(|child| child.is_element() && tag_of(*child) == settings)
        .find_map(|settings| child_named(settings, &hidden_tag))
        .is_some_and(|hidden| stripped(&leading_text(hidden)).to_lowercase() == "true");
    Some(TaskDefinition { actions, triggers, hidden })
}

/// What a top-down walk meets: a file, or a folder it could not list.
enum Visited<'a> {
    File(PathBuf),
    Unlisted(&'a Path),
}

/// Walk a folder top-down as Python's `os.walk` does, each folder's names sorted, a linked folder
/// named but not entered. Takes the folder and what to do with each file and each folder that
/// cannot be listed, in the order met.
fn walk_sorted(folder: &Path, visit: &mut dyn FnMut(Visited<'_>)) {
    let Ok(listing) = fs::read_dir(folder) else {
        visit(Visited::Unlisted(folder));
        return;
    };
    let (mut folders, mut files): (Vec<OsString>, Vec<OsString>) = (Vec::new(), Vec::new());
    for found in listing {
        let Ok(found) = found else {
            visit(Visited::Unlisted(folder));
            return;
        };
        let is_folder = fs::metadata(found.path()).is_ok_and(|kind| kind.is_dir());
        if is_folder { folders.push(found.file_name()) } else { files.push(found.file_name()) }
    }
    folders.sort_by_key(|name| text_order(name));
    files.sort_by_key(|name| text_order(name));
    for name in files {
        visit(Visited::File(folder.join(name)));
    }
    for name in folders {
        let path = folder.join(name);
        if !fs::symlink_metadata(&path).is_ok_and(|kind| kind.file_type().is_symlink()) {
            walk_sorted(&path, visit);
        }
    }
}

/// Read every scheduled task's definition. Takes the Tasks folder and the list each place that
/// cannot be read is added to. Returns one entry per action that runs a program.
pub fn task_entries(folder: Option<&Path>, unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let Some(folder) = folder else { return Vec::new() };
    let mut found = Vec::new();
    walk_sorted(folder, &mut |visited| match visited {
        Visited::Unlisted(place) => unread.push(path_key(place)),
        Visited::File(path) => found.extend(task_file_entries(&path, unread)),
    });
    found
}

/// Read one task file. Takes its path and the list it is added to when it cannot be read. Returns
/// one entry per action that runs a program.
fn task_file_entries(path: &Path, unread: &mut Vec<SurrogateText>) -> Vec<AutorunEntry> {
    let Some(mut raw) = regular_bytes(path) else {
        unread.push(SurrogateText::from(path_key(path).with_surrogates_replaced()));
        return Vec::new();
    };
    raw.truncate(MAX_READ);
    let Some(task) = parse_task(&raw) else {
        unread.push(SurrogateText::from(path_key(path).with_surrogates_replaced()));
        return Vec::new();
    };
    let body = windows_text(&raw);
    let mut found = Vec::new();
    for (command, arguments) in task.actions {
        let line = stripped(&format!("{command} {arguments}")).to_string();
        let mut entry = AutorunEntry::new(WINDOWS_SCHEDULED_TASK, path);
        entry.argv = split_command(&line);
        entry.body = body.clone();
        entry.shell_lines = vec![line];
        entry.argv_is_exact = false;
        entry.persistence = task.triggers.iter().map(|trigger| SurrogateText::from(trigger.as_str())).collect();
        entry.notes = if task.hidden { "hidden from the Task Scheduler list".to_string() } else { String::new() };
        found.push(entry);
    }
    found
}
