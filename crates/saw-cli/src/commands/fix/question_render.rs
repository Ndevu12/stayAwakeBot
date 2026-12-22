//! The text a terminal shows before each question: an uncertain file with a safe preview, a delivery's files grouped by folder, a known-malicious package.

use std::collections::BTreeMap;

use saw_model::fix_report::questions::{DeliveryQuestion, DependencyQuestion, UncertainItem};
use saw_utils::characters::is_other_category;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

/// The most folders a delivery lists, numbered.
pub const FOLDERS_LISTED: usize = 20;
/// The most files listed under each folder.
pub const NAMES_LISTED_PER_FOLDER: usize = 8;
const READ_CAP: usize = 4096;
const MAX_LINES: usize = 20;
const WIDTH: usize = 100;
const OPAQUE_CATEGORIES: [&str; 2] = ["fake-font", "supply-chain-dep"];
const DECLARING_FILES_SHOWN: usize = 5;
const TOP_LEVEL: &str = "(top level)";
const HEADER: &str = "─── saw is unsure about this file — do NOT trust what the file itself says ───";
const HEADER_CONFIRMED: &str = "─── saw confirmed this file is malicious but could not clean it automatically — do NOT trust what the file itself says ───";
const FOOTER: &str = "─── end of preview ───";
const DELIVERY_HEADER: &str = "─── files added in the same commit as the malware saw is removing — saw cannot tell them from your own work ───";
const DEPENDENCY_HEADER: &str = "─── a known-malicious package your project declares ───";

/// A group of a delivery's files: its folder and its paths.
pub type FolderGroup = (String, Vec<SurrogateText>);

fn shown(text: &str) -> String {
    plain(&SurrogateText::from(text), PLAIN_LIMIT)
}

fn divider() -> String {
    "─".repeat(72)
}

/// Tell whether bytes are not human-readable text: a NUL byte, or over 30% control or undecodable characters.
fn is_binary(raw: &[u8]) -> bool {
    if raw.contains(&0) {
        return true;
    }
    if raw.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(raw);
    let total = text.chars().count();
    let unreadable = text.chars().filter(|&ch| ch == '\u{fffd}' || (is_other_category(ch) && !matches!(ch, '\t' | '\n' | '\r'))).count();
    unreadable as f64 / total as f64 > 0.30
}

/// Tell whether the terminal withholds this file's bytes.
pub fn content_withheld(item: &UncertainItem) -> bool {
    if OPAQUE_CATEGORIES.contains(&item.category.as_str()) {
        return true;
    }
    let raw = &item.preview[..item.preview.len().min(READ_CAP)];
    raw.is_empty() || is_binary(raw)
}

fn origin_line(item: &UncertainItem) -> String {
    if !item.introduced_by.is_empty() && !item.arrived_with_removed.is_empty() {
        let count = item.arrived_with_removed.len();
        let paths: Vec<String> = item.arrived_with_removed.iter().map(|path| shown(path)).collect();
        return format!("origin:  arrived in commit {} with {count} file{} saw is already removing: {}", shown(&item.introduced_by), if count == 1 { "" } else { "s" }, paths.join(", "));
    }
    if item.origin_unread {
        return "origin:  git could not read what this file arrived with — treat with caution".to_string();
    }
    "origin:  no commit ties it to the malware — treat with caution".to_string()
}

fn body(item: &UncertainItem) -> Vec<String> {
    if OPAQUE_CATEGORIES.contains(&item.category.as_str()) {
        return vec!["  saw is not printing the contents — judge this from the finding above, not the bytes".to_string()];
    }
    if content_withheld(item) {
        return vec![format!("  binary or unreadable content ({} bytes) — saw is not printing it", item.preview.len())];
    }
    let text = String::from_utf8_lossy(&item.preview[..item.preview.len().min(READ_CAP)]).into_owned();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<String> = lines.iter().take(MAX_LINES).enumerate().map(|(at, line)| format!("  {:>3}│ {}", at + 1, plain(&SurrogateText::from(*line), WIDTH))).collect();
    if lines.len() > MAX_LINES || item.preview.len() > READ_CAP {
        out.push(format!("  … more not shown (showing the first {} lines) …", lines.len().min(MAX_LINES)));
    }
    out
}

/// Show one uncertain file: a header warning not to trust it, its path, type, reason and origin, then a preview or a withheld note.
pub fn render_item(item: &UncertainItem) -> String {
    let mut head = vec![
        if item.confirmed { HEADER_CONFIRMED } else { HEADER }.to_string(),
        format!("  path:    {}", shown(&item.path)),
        format!("  type:    {}{}", shown(&item.category), if item.signature_id.is_empty() { String::new() } else { format!("  ({})", shown(&item.signature_id)) }),
    ];
    if !item.description.is_empty() {
        head.push(format!("  why:     {}", shown(&item.description)));
    }
    head.push(format!("  {}", origin_line(item)));
    if item.restore_candidate.is_some() {
        let source = shown(&item.restore_source);
        head.push(format!("  restore: saw can put back the clean version from {}", if source.is_empty() { "an earlier commit" } else { &source }));
    }
    head.push(divider());
    head.extend(body(item));
    head.push(FOOTER.to_string());
    head.join("\n")
}

fn grouped(question: &DeliveryQuestion, folder_of: &dyn Fn(&str) -> String) -> Vec<FolderGroup> {
    let mut sorted: Vec<&SurrogateText> = question.files.iter().map(|file| &file.path).collect();
    sorted.sort();
    let mut folders: BTreeMap<String, Vec<SurrogateText>> = BTreeMap::new();
    for path in sorted {
        folders.entry(folder_of(&path.with_surrogates_replaced())).or_default().push(path.clone());
    }
    folders.into_iter().collect()
}

fn parent_folder(path: &str) -> String {
    match path.rfind('/') {
        Some(at) => {
            let head = &path[..=at];
            let trimmed = head.trim_end_matches('/');
            if trimmed.is_empty() { head.to_string() } else { trimmed.to_string() }
        }
        None => String::new(),
    }
}

/// Group a delivery's files by folder in the order they are numbered, by top folder past the folder limit.
pub fn delivery_groups(question: &DeliveryQuestion) -> Vec<FolderGroup> {
    let groups = grouped(question, &parent_folder);
    if groups.len() <= FOLDERS_LISTED {
        return groups;
    }
    grouped(question, &|path| path.split_once('/').map_or(String::new(), |(top, _)| top.to_string()))
}

fn named_in_group(path: &SurrogateText, folder: &str, blobs: &BTreeMap<&SurrogateText, &str>, clashes: &[String]) -> String {
    let whole = path.with_surrogates_replaced();
    let name = shown(if folder.is_empty() { &whole } else { whole.get(folder.len() + 1..).unwrap_or_default() });
    if clashes.contains(&shown(&whole)) { format!("{name} [{}]", blobs[path].chars().take(12).collect::<String>()) } else { name }
}

fn named_by_note(path: &str, question: &DeliveryQuestion) -> String {
    match question.named_by.iter().rev().find(|(named, _)| named == path) {
        None => String::new(),
        Some((_, 0)) => " (named by none)".to_string(),
        Some((_, count)) => format!(" (named by {count})"),
    }
}

/// Show one delivery commit and the files it added, numbered for the operator to choose from.
pub fn render_delivery(question: &DeliveryQuestion) -> String {
    let blobs: BTreeMap<&SurrogateText, &str> = question.files.iter().map(|file| (&file.path, file.blob.as_str())).collect();
    let names: Vec<String> = question.files.iter().map(|file| plain(&file.path, PLAIN_LIMIT)).collect();
    let clashes: Vec<String> = names.iter().filter(|name| names.iter().filter(|other| other == name).count() > 1).cloned().collect();
    let date = plain(&question.date, PLAIN_LIMIT);
    let mut lines = vec![
        DELIVERY_HEADER.to_string(),
        format!("  commit:  {}  ({})  the commit says: \"{}\"", shown(&question.commit.chars().take(12).collect::<String>()), if date.is_empty() { "no date" } else { &date }, plain(&question.subject, 120)),
    ];
    if question.recorded {
        lines.push("           saw recorded this commit in an earlier run, before replacing it".to_string());
    }
    let removing: Vec<String> = question.removing.iter().map(|path| plain(path, PLAIN_LIMIT)).collect();
    lines.push(format!("  saw is removing from it:  {}", if removing.is_empty() { "its payload".to_string() } else { removing.join(", ") }));
    lines.push(format!("  it also added {} file(s) with no finding of their own:", question.files.len()));
    let groups = delivery_groups(question);
    for (number, (folder, paths)) in groups.iter().take(FOLDERS_LISTED).enumerate().map(|(at, group)| (at + 1, group)) {
        let label = if folder.is_empty() { TOP_LEVEL.to_string() } else { shown(&format!("{folder}/")) };
        lines.push(format!("    {number}  {label}  ({} file(s))", paths.len()));
        let entries: Vec<String> = paths.iter().take(NAMES_LISTED_PER_FOLDER).enumerate().map(|(at, path)| format!("{number}.{} {}{}", at + 1, named_in_group(path, folder, &blobs, &clashes), named_by_note(&path.with_surrogates_replaced(), question))).collect();
        lines.push(format!("         {}", entries.join("   ")));
        if paths.len() > NAMES_LISTED_PER_FOLDER {
            lines.push(format!("         … and {} more — choosing {number} takes all of them", paths.len() - NAMES_LISTED_PER_FOLDER));
        }
    }
    if groups.len() > FOLDERS_LISTED {
        let rest: usize = groups[FOLDERS_LISTED..].iter().map(|(_, paths)| paths.len()).sum();
        lines.push(format!("    … and {} more folders ({rest} file(s)) — 'all' takes them too", groups.len() - FOLDERS_LISTED));
    }
    if !question.changed.is_empty() {
        let listed: Vec<String> = question.changed.iter().take(NAMES_LISTED_PER_FOLDER).map(|path| shown(path)).collect();
        let hidden = question.changed.len() - listed.len();
        lines.push(format!("  it also changed, and saw leaves to you: {}{}", listed.join(", "), if hidden > 0 { format!(" and {hidden} more") } else { String::new() }));
    }
    lines.push(divider());
    lines.join("\n")
}

/// Show one known-malicious package the project declares and what removing or keeping it means.
pub fn render_dependency(question: &DependencyQuestion) -> String {
    let versions: Vec<String> = question.versions.iter().map(|version| shown(version)).collect();
    let package = if versions.is_empty() { shown(&question.name) } else { format!("{} {}", shown(&question.name), versions.join(", ")) };
    let listed: Vec<String> = question.declared_in.iter().take(DECLARING_FILES_SHOWN).map(|path| shown(path)).collect();
    let hidden = question.declared_in.len() - listed.len();
    [
        DEPENDENCY_HEADER.to_string(),
        format!("  {package} is a known-malicious package."),
        format!("  your project declares it in: {}{}", listed.join(", "), if hidden > 0 { format!(" and {hidden} more") } else { String::new() }),
        "  removing it can break code that uses it; keeping it means the next install brings it back.".to_string(),
        divider(),
    ]
    .join("\n")
}
