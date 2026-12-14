//! Resolves one command line into what it runs: the interpreter, the file it runs, the arguments
//! that are code, and whether the program arrives on standard input, lone surrogates kept in place.

use crate::characters::{is_digit, is_word, point_holds};
use crate::encodings::surrogate_text::{SurrogateStr, SurrogateText};

/// The POSIX shells.
pub const POSIX_SHELLS: [&str; 5] = ["sh", "bash", "zsh", "dash", "ksh"];

/// The programs that run a script or code they are given.
pub const INTERPRETERS: [&str; 18] =
    ["node", "nodejs", "deno", "bun", "python", "python2", "python3", "ruby", "perl", "php", "sh", "bash", "zsh", "dash", "ksh", "osascript", "tsx", "ts-node"];
const EXEC_WRAPPERS: [&str; 10] = ["env", "sudo", "nohup", "nice", "setsid", "exec", "command", "stdbuf", "time", "doas"];
/// The system folders a real program is installed in.
pub const SYSTEM_BIN_DIRS: [&str; 7] = ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/opt/homebrew/bin", "/opt/local/bin"];
const EXE_SUFFIXES: [&str; 4] = ["exe", "bat", "cmd", "com"];
const PYTHONS: [&str; 3] = ["python", "python2", "python3"];

/// What one command line runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invocation {
    pub interpreter: Option<SurrogateText>,
    pub is_posix_shell: bool,
    pub payload_path: Option<SurrogateText>,
    pub code_args: Vec<SurrogateText>,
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
pub fn wrapper_value_options(name: &str) -> &'static [&'static str] {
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
pub fn folder_of(path: SurrogateStr<'_>) -> SurrogateText {
    let points: Vec<u32> = path.points().collect();
    let slash = u32::from('/');
    let head = &points[..points.iter().rposition(|point| *point == slash).map_or(0, |at| at + 1)];
    let kept = if head.iter().all(|point| *point == slash) { head } else { &head[..head.iter().rposition(|point| *point != slash).map_or(0, |at| at + 1)] };
    SurrogateText::from_code_points(kept.to_vec())
}

/// Give a program path's comparable name: its base name with case folded, trailing version and
/// executable suffixes dropped. Takes the path. Returns the name.
pub fn program_name(arg: SurrogateStr<'_>) -> SurrogateText {
    let mut name = arg.after_last('/').casefold();
    while let Some((kept, suffix)) = name.view().rsplit_once('.') {
        let digits = !suffix.is_empty() && suffix.points().all(|point| point_holds(point, is_digit));
        if !(digits || suffix.is_one_of(&EXE_SUFFIXES)) {
            break;
        }
        name = kept.to_text();
    }
    name
}

/// Name the wrapper a word runs, when it names one unqualified or in a system folder. Takes the word.
/// Returns the wrapper's name, or None.
fn wrapper_name(arg: SurrogateStr<'_>) -> Option<&'static str> {
    let name = program_name(arg);
    let folder = folder_of(arg);
    let wrapper = EXEC_WRAPPERS.iter().find(|wrapper| name.view().is(wrapper))?;
    (folder.view().is_empty() || folder.view().is_one_of(&SYSTEM_BIN_DIRS)).then_some(*wrapper)
}

/// Tell whether a word sets a variable for the command. Takes the word. Returns the answer.
pub fn is_assignment(arg: SurrogateStr<'_>) -> bool {
    let mut points = arg.points();
    if !points.next().and_then(char::from_u32).is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_') {
        return false;
    }
    let mut run = 0;
    for point in points {
        if run <= 255 && point_holds(point, is_word) {
            run += 1;
            continue;
        }
        return run <= 255 && point == u32::from('=');
    }
    false
}

/// Find the word of a command line that names the program it runs, past wrappers, their options and
/// variable settings. Takes the words. Returns its position.
pub fn program_index(argv: &[SurrogateText]) -> usize {
    let mut at = 0;
    while at < argv.len() {
        let Some(wrapper) = wrapper_name(argv[at].view()) else { break };
        let value_options = wrapper_value_options(wrapper);
        at += 1;
        while at < argv.len() {
            let arg = argv[at].view();
            if arg.is_one_of(value_options) {
                at += 2;
            } else if (arg.starts_with("-") && !arg.is("-")) || is_assignment(arg) {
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
pub fn is_shell_code_flag(arg: SurrogateStr<'_>) -> bool {
    let letters = arg.strip_prefix("-").filter(|letters| letters.points().all(|point| char::from_u32(point).is_some_and(|ch| ch.is_ascii_alphabetic())));
    (2..=6).contains(&arg.point_count()) && arg.ends_with("c") && letters.is_some()
}

/// Resolve one command line into what it runs. Takes its words, which may hold lone surrogates.
/// Returns what it runs, empty when the walk loses the line.
pub fn resolve_invocation(argv: &[SurrogateText]) -> Invocation {
    let at = program_index(argv);
    let Some(interpreter) = argv.get(at).filter(|word| !word.view().starts_with("-")) else { return Invocation::default() };
    let base_name = program_name(interpreter.view());
    let Some(base) = INTERPRETERS.iter().copied().find(|name| base_name.view().is(name)) else {
        return Invocation { interpreter: Some(interpreter.clone()), payload_path: Some(interpreter.clone()), ..Invocation::default() };
    };
    let rest = &argv[at + 1..];
    let shell = POSIX_SHELLS.contains(&base);
    let (mut code, mut path, mut from_stdin, mut operand, mut skip) = (Vec::new(), None, false, "script", false);
    let mut named_subcommands = subcommands(base);
    for (index, word) in rest.iter().enumerate() {
        let arg = word.view();
        if std::mem::take(&mut skip) {
            continue;
        }
        if arg.is_one_of(stdin_flags(base)) {
            from_stdin = true;
        }
        if arg.is_one_of(code_flags(base)) || (shell && is_shell_code_flag(arg)) {
            code.extend(rest.get(index + 1).cloned());
            break;
        }
        if PYTHONS.contains(&base) && arg.is("-m") {
            break;
        }
        if arg.is_one_of(value_options(base)) {
            skip = true;
            continue;
        }
        if !arg.starts_with("-") {
            if let Some((_, names)) = named_subcommands.iter().find(|(name, _)| arg.is(name)) {
                operand = names;
                named_subcommands = &[];
                continue;
            }
            if operand == "code" { code.push(word.clone()) } else { path = Some(word.clone()) }
            break;
        }
    }
    Invocation { interpreter: Some(interpreter.clone()), is_posix_shell: shell, payload_path: path, code_args: code, reads_stdin: from_stdin }
}
