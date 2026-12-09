//! Resolves one command line into what it runs: the interpreter, the file it runs, the arguments
//! that are code, and whether the program arrives on standard input.

use crate::characters::{is_decimal, is_word};

/// The POSIX shells.
pub const POSIX_SHELLS: [&str; 5] = ["sh", "bash", "zsh", "dash", "ksh"];

const INTERPRETERS: [&str; 18] =
    ["node", "nodejs", "deno", "bun", "python", "python2", "python3", "ruby", "perl", "php", "sh", "bash", "zsh", "dash", "ksh", "osascript", "tsx", "ts-node"];
const EXEC_WRAPPERS: [&str; 10] = ["env", "sudo", "nohup", "nice", "setsid", "exec", "command", "stdbuf", "time", "doas"];
const SYSTEM_BIN_DIRS: [&str; 7] = ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/opt/homebrew/bin", "/opt/local/bin"];
const EXE_SUFFIXES: [&str; 4] = ["exe", "bat", "cmd", "com"];
const PYTHONS: [&str; 3] = ["python", "python2", "python3"];

/// What one command line runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    pub interpreter: Option<String>,
    pub is_posix_shell: bool,
    pub payload_path: Option<String>,
    pub code_args: Vec<String>,
    pub reads_stdin: bool,
}

/// List the flags that make a program read its code from standard input. Takes its name. Returns them.
fn stdin_flags(name: &str) -> &'static [&'static str] {
    match name {
        _ if POSIX_SHELLS.contains(&name) => &["-s"],
        "python" | "python2" | "python3" | "node" | "nodejs" | "deno" | "bun" | "ruby" | "perl" => &["-"],
        "php" => &["-r-"],
        _ => &[],
    }
}

/// List the flags that hand a program code to run. Takes its name. Returns them.
fn code_flags(name: &str) -> &'static [&'static str] {
    match name {
        _ if POSIX_SHELLS.contains(&name) || PYTHONS.contains(&name) => &["-c"],
        "node" | "nodejs" | "bun" => &["-e", "--eval", "-p", "--print"],
        "deno" => &["-e", "--eval"],
        "ruby" | "osascript" => &["-e"],
        "perl" => &["-e", "-E"],
        "php" => &["-r"],
        _ => &[],
    }
}

/// List a program's subcommands with what the word after each names. Takes its name. Returns them.
fn subcommands(name: &str) -> &'static [(&'static str, &'static str)] {
    match name {
        "deno" => &[("run", "script"), ("serve", "script"), ("eval", "code")],
        "bun" => &[("run", "script")],
        _ => &[],
    }
}

/// List the options of a program that take the next word as their value. Takes its name. Returns them.
fn value_options(name: &str) -> &'static [&'static str] {
    match name {
        "deno" => &["--cert", "--conditions", "--config", "-c", "--ext", "--import-map", "--location", "--min-dep-age", "--node-modules-linker", "--seed", "--port", "--host"],
        "bun" => &[
            "--cwd", "--env-file", "--tsconfig-override", "--define", "-d", "--drop", "--loader", "-l", "--conditions", "--main-fields",
            "--extension-order", "--jsx-factory", "--jsx-fragment", "--jsx-import-source", "--jsx-runtime", "--port", "--fetch-preconnect",
            "--max-http-header-size", "--dns-result-order", "--user-agent", "--console-depth", "--unhandled-rejections", "--filter", "-F",
            "--elide-lines", "--shell", "--title", "--watch-kill-signal",
        ],
        _ => &[],
    }
}

/// List the options of a wrapper that take the next word as their value. Takes its name. Returns them.
fn wrapper_value_options(name: &str) -> &'static [&'static str] {
    match name {
        "sudo" => &["-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "--close-from", "-h", "--host", "-r", "--role", "-t", "--type", "-U", "--other-user"],
        "doas" => &["-u", "-C"],
        "env" => &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
        "nice" => &["-n", "--adjustment"],
        "stdbuf" => &["-i", "--input", "-o", "--output", "-e", "--error"],
        "time" => &["-f", "--format", "-o", "--output"],
        _ => &[],
    }
}

/// Give the folder part of a slash-separated path. Takes the path. Returns everything before its last
/// slash, trailing slashes dropped unless it is only slashes.
pub fn folder_of(path: &str) -> &str {
    let head = &path[..path.rfind('/').map_or(0, |at| at + 1)];
    if head.is_empty() || head.chars().all(|ch| ch == '/') { head } else { head.trim_end_matches('/') }
}

/// Fold a name's case for comparison with program names. Takes the name. Returns it folded.
fn folded(name: &str) -> String {
    name.chars()
        .flat_map(char::to_lowercase)
        .flat_map(|ch| match ch {
            'ß' => vec!['s', 's'],
            'ſ' => vec!['s'],
            other => vec![other],
        })
        .collect()
}

/// Give a program path's comparable name: its base name with case folded, trailing version and
/// executable suffixes dropped. Takes the path. Returns the name.
pub fn program_name(arg: &str) -> String {
    let mut name = folded(arg.rsplit('/').next().unwrap_or(arg));
    while let Some(dot) = name.rfind('.') {
        let suffix = &name[dot + 1..];
        let digits = !suffix.is_empty() && suffix.chars().all(is_decimal);
        if !(digits || EXE_SUFFIXES.contains(&suffix)) {
            break;
        }
        name.truncate(dot);
    }
    name
}

/// Name the wrapper a word runs, when it names one unqualified or in a system folder. Takes the word.
/// Returns the wrapper's name, or None.
fn wrapper_name(arg: &str) -> Option<String> {
    let name = program_name(arg);
    let folder = folder_of(arg);
    (EXEC_WRAPPERS.contains(&name.as_str()) && (folder.is_empty() || SYSTEM_BIN_DIRS.contains(&folder))).then_some(name)
}

/// Tell whether a word sets a variable for the command. Takes the word. Returns the answer.
fn is_assignment(arg: &str) -> bool {
    let mut chars = arg.chars();
    if !chars.next().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_') {
        return false;
    }
    let run = chars.clone().take_while(|ch| is_word(*ch)).count();
    run <= 255 && chars.nth(run) == Some('=')
}

/// Find the word of a command line that names the program it runs, past wrappers, their options and
/// variable settings. Takes the words. Returns its position.
fn program_index(argv: &[String]) -> usize {
    let mut at = 0;
    while at < argv.len() {
        let Some(wrapper) = wrapper_name(&argv[at]) else { break };
        let value_options = wrapper_value_options(&wrapper);
        at += 1;
        while at < argv.len() {
            let arg = &argv[at];
            if value_options.contains(&arg.as_str()) {
                at += 2;
            } else if (arg.starts_with('-') && arg != "-") || is_assignment(arg) {
                at += 1;
            } else {
                break;
            }
        }
    }
    at
}

/// Tell whether a word is a shell's `-c` flag, alone or after other letters. Takes the word. Returns
/// the answer.
fn is_shell_code_flag(arg: &str) -> bool {
    (2..=6).contains(&arg.len()) && arg.starts_with('-') && arg.ends_with('c') && arg[1..].chars().all(|ch| ch.is_ascii_alphabetic())
}

/// Resolve one command line into what it runs. Takes its words. Returns what it runs, empty when the
/// walk loses the line.
pub fn resolve_invocation(argv: &[String]) -> Invocation {
    let at = program_index(argv);
    let Some(interpreter) = argv.get(at).filter(|word| !word.starts_with('-')) else { return Invocation::default() };
    let base = program_name(interpreter);
    if !INTERPRETERS.contains(&base.as_str()) {
        return Invocation { interpreter: Some(interpreter.clone()), payload_path: Some(interpreter.clone()), ..Invocation::default() };
    }
    let rest = &argv[at + 1..];
    let shell = POSIX_SHELLS.contains(&base.as_str());
    let (mut code, mut path, mut from_stdin, mut operand, mut skip) = (Vec::new(), None, false, "script", false);
    let mut named_subcommands = subcommands(&base);
    for (index, arg) in rest.iter().enumerate() {
        if std::mem::take(&mut skip) {
            continue;
        }
        if stdin_flags(&base).contains(&arg.as_str()) {
            from_stdin = true;
        }
        if code_flags(&base).contains(&arg.as_str()) || (shell && is_shell_code_flag(arg)) {
            code.extend(rest.get(index + 1).cloned());
            break;
        }
        if PYTHONS.contains(&base.as_str()) && arg == "-m" {
            break;
        }
        if value_options(&base).contains(&arg.as_str()) {
            skip = true;
            continue;
        }
        if !arg.starts_with('-') {
            if let Some((_, names)) = named_subcommands.iter().find(|(name, _)| name == arg) {
                operand = names;
                named_subcommands = &[];
                continue;
            }
            if operand == "code" { code.push(arg.clone()) } else { path = Some(arg.clone()) }
            break;
        }
    }
    Invocation { interpreter: Some(interpreter.clone()), is_posix_shell: shell, payload_path: path, code_args: code, reads_stdin: from_stdin }
}
