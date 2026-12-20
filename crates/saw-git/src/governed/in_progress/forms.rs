//! Checks each file git keeps for an operation in progress against the form git writes it in, and
//! reads the commits and trees those files name.

/// The form git writes an operation's file in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    OneCommit,
    OneTree,
    Text,
    Todo,
    Count,
    Flag,
    CommitLines,
    Branch,
    MergeMode,
    Signing,
}

/// The folder a rebase keeps its state in.
pub const REBASE_STATE: &str = "rebase-merge";
const SHORTEST_ABBREVIATION: usize = 4;
const NOT_IN_A_BRANCH_NAME: &[u8] = b" \t\r~^:?*[\\";

/// Name the form of a file at the top of a git directory, None for one saw never carries.
pub(crate) fn root_form(name: &str) -> Option<Form> {
    Some(match name {
        "MERGE_HEAD" | "CHERRY_PICK_HEAD" | "REVERT_HEAD" | "REBASE_HEAD" | "ORIG_HEAD" => Form::OneCommit,
        "MERGE_MSG" | "SQUASH_MSG" => Form::Text,
        "MERGE_MODE" => Form::MergeMode,
        "AUTO_MERGE" => Form::OneTree,
        _ => return None,
    })
}

/// Name the form of a file in a rebase's state folder, None for one saw never carries.
pub(crate) fn rebase_state_form(name: &str) -> Option<Form> {
    Some(match name {
        "head-name" => Form::Branch,
        "onto" | "orig-head" | "stopped-sha" => Form::OneCommit,
        "git-rebase-todo" | "git-rebase-todo.backup" | "done" => Form::Todo,
        "end" | "msgnum" => Form::Count,
        "message" | "author-script" | "patch" => Form::Text,
        "interactive" | "drop_redundant_commits" | "no-reschedule-failed-exec" => Form::Flag,
        "rewritten-list" | "rewritten-pending" => Form::CommitLines,
        "gpg_sign_opt" => Form::Signing,
        _ => return None,
    })
}

/// Name the form of the file at a place in a git directory.
pub(crate) fn form_of(place: &str) -> Option<Form> {
    match place.strip_prefix(REBASE_STATE).and_then(|rest| rest.strip_prefix('/')) {
        Some(name) => rebase_state_form(name),
        None => root_form(place),
    }
}

/// Tell whether a file's bytes are in the form git writes it in.
pub(crate) fn in_form(form: Form, data: &[u8]) -> bool {
    match form {
        Form::Text => true,
        Form::Flag => data.is_empty(),
        Form::OneCommit | Form::OneTree => data.strip_suffix(b"\n").is_some_and(is_object_id),
        Form::Count => data.strip_suffix(b"\n").is_some_and(|count| !count.is_empty() && count.iter().all(u8::is_ascii_digit)),
        Form::MergeMode => data.is_empty() || data == b"no-ff",
        Form::Signing => data.starts_with(b"-S") && !data.iter().any(|byte| b" \t\r\n".contains(byte)),
        Form::Branch => {
            let name = data.strip_suffix(b"\n").unwrap_or_default();
            name == b"detached HEAD"
                || (name.starts_with(b"refs/heads/") && data.iter().filter(|byte| **byte == b'\n').count() == 1 && !name.iter().any(|byte| NOT_IN_A_BRANCH_NAME.contains(byte)))
        }
        Form::CommitLines => lines(data).iter().all(|line| {
            let words = words(line);
            !words.is_empty() && words.iter().all(|word| is_object_id(word))
        }),
        Form::Todo => lines(data).iter().all(|line| line.is_empty() || line.starts_with(b"#") || is_pick(line)),
    }
}

/// Tell whether a todo line picks one commit.
pub(crate) fn is_pick(line: &[u8]) -> bool {
    let mut words = line.splitn(3, |byte| *byte == b' ');
    words.next() == Some(b"pick") && words.next().is_some_and(is_object_id)
}

/// Tell whether a word is a full object id.
pub fn is_object_id(word: &[u8]) -> bool {
    matches!(word.len(), 40 | 64) && word.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Tell whether a word is an object id or the start of one.
pub(crate) fn is_abbreviation(word: &[u8]) -> bool {
    (SHORTEST_ABBREVIATION..=64).contains(&word.len()) && word.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Read the one object id a file names, empty when it names none.
pub fn id_in(data: &[u8]) -> String {
    let trimmed = data.trim_ascii();
    if is_object_id(trimmed) { String::from_utf8_lossy(trimmed).into_owned() } else { String::new() }
}

/// Read the commits a rebase todo picks, in order.
pub fn picks_in(todo: &[u8]) -> Vec<String> {
    lines(todo).into_iter().filter(|line| is_pick(line)).map(|line| String::from_utf8_lossy(second_word(line)).into_owned()).collect()
}

/// Tell whether a rebase todo holds nothing but picks.
pub fn only_picks(todo: &[u8]) -> bool {
    in_form(Form::Todo, todo)
}

/// Split bytes at each line ending, `\n`, `\r\n` or `\r`, with no empty line after the last ending.
pub(crate) fn lines(data: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let mut start = 0;
    let mut at = 0;
    while at < data.len() {
        if data[at] == b'\n' || data[at] == b'\r' {
            found.push(&data[start..at]);
            at += if data[at] == b'\r' && data.get(at + 1) == Some(&b'\n') { 2 } else { 1 };
            start = at;
        } else {
            at += 1;
        }
    }
    if start < data.len() {
        found.push(&data[start..]);
    }
    found
}

/// Split a line at runs of ASCII whitespace.
pub(crate) fn words(line: &[u8]) -> Vec<&[u8]> {
    line.split(|byte| byte.is_ascii_whitespace() || *byte == 0x0b).filter(|word| !word.is_empty()).collect()
}

/// Read the word after the first space of a line.
pub(crate) fn second_word(line: &[u8]) -> &[u8] {
    line.split(|byte| *byte == b' ').nth(1).unwrap_or_default()
}
