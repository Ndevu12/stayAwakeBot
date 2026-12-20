//! Reads a program's text for the commands it hands a shell or a process spawner, and its `#!`
//! line for the program the file is handed to.

use std::sync::LazyLock;

use saw_utils::invocation::{wrapper_value_options, INTERPRETERS, POSIX_SHELLS};
use saw_utils::patterns::{Pattern, PatternError};

use super::shell_code::shell_code_args;
use super::shell_lines::{shell_command_lines, MAX_SHELL_SCRIPT};
use super::words::name_of;
use saw_utils::patterns::compiled;
use saw_utils::program_text::stripped;
use saw_utils::shell_words::command_words;

/// The characters skipped before a script's first line: a byte-order mark and whitespace.
pub const LEADING_NOISE: [char; 5] = ['\u{feff}', ' ', '\t', '\r', '\n'];

const MORE_NON_SHELL_INTERPRETERS: [&str; 60] = [
    "pwsh", "powershell", "tclsh", "wish", "expect", "awk", "gawk", "mawk", "nawk", "lua", "luajit", "rscript", "groovy",
    "java", "swift", "elixir", "escript", "julia", "raku", "guile", "racket", "gjs", "qjs", "uv", "uvx", "pipx", "pypy",
    "pypy3", "ipython", "jython", "micropython", "npx", "pnpm", "pnpx", "yarn", "bunx", "zx", "nu", "nushell", "xonsh",
    "elvish", "ion", "dotnet", "cargo", "go", "kotlin", "kscript", "scala", "clojure", "bb", "lua5", "jruby", "hy",
    "coffee", "runghc", "runhaskell", "stack", "nim", "crystal", "erl",
];

const STRING_LIST: &str = r#"[\[(]\s{0,16}(?:['"](?:\\.|[^'"\\\n]){0,1024}['"]\s{0,16},?\s{0,16}){1,64}[\])]"#;
static SPAWN_STRING: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(&format!(
        concat!(
            r"(?:\b(?:system|popen|exec|execv|execve|execvp|execvpe|execl|execlp|execSync|execFile|",
            r"execFileSync|spawn|spawnSync|run|call|check_call|check_output|Popen|getoutput|",
            r"getstatusoutput|shell_exec|passthru|proc_open)\s{{0,16}}\(\s{{0,16}}(?:\w{{1,32}}\s{{0,16}}=\s{{0,16}})?",
            r"|\bdo\s{{1,8}}shell\s{{1,8}}script\s{{1,8}})",
            r#"(?:(?P<q>['"`])(?P<s>(?:\\.|(?!(?P=q))[^\\]){{0,4096}})(?P=q)"#,
            r"(?:\s{{0,16}},\s{{0,16}}(?:\w{{1,32}}\s{{0,16}}=\s{{0,16}})?(?P<l2>{list}))?",
            r"|(?P<l>{list}))"
        ),
        list = STRING_LIST
    ))
});
static QUOTED_ITEM: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r#"['"]((?:\\.|[^'"\\\n]){0,1024})['"]"#));

/// Tell whether a program name is an interpreter known not to be a shell. Takes the name. Returns
/// the answer.
fn is_non_shell_interpreter(name: &str) -> bool {
    (INTERPRETERS.contains(&name) && !POSIX_SHELLS.contains(&name)) || MORE_NON_SHELL_INTERPRETERS.contains(&name)
}

/// Name the program a `#!` line hands the file to, past `env`, its options and its assignments.
/// Takes the file's text. Returns the program's comparable name, or None without a `#!` line.
pub fn shebang_program(text: &str) -> Option<String> {
    let first = text.trim_start_matches(LEADING_NOISE).split('\n').next().unwrap_or_default();
    let rest = first.strip_prefix("#!")?;
    let mut tokens = command_words(stripped(rest));
    if tokens.first().is_some_and(|token| name_of(token) == "env") {
        tokens.remove(0);
        while tokens.first().is_some_and(|token| token.starts_with('-')) {
            let takes_value = wrapper_value_options("env").contains(&tokens[0].as_str()) && tokens[0] != "-S" && tokens[0] != "--split-string";
            tokens.drain(..(if takes_value { 2 } else { 1 }).min(tokens.len()));
        }
        while tokens.first().is_some_and(|token| token.contains('=')) {
            tokens.remove(0);
        }
    }
    tokens.first().map(|token| name_of(token))
}

/// Tell whether a shell runs a file, false for a `#!` line naming an interpreter known
/// not to be a shell. Takes the file's text. Returns the answer.
pub fn runs_as_shell_text(text: &str) -> bool {
    !shebang_program(text).is_some_and(|name| is_non_shell_interpreter(&name))
}

/// List the shell command lines of every command string a program's text hands a shell or a
/// process spawner, with the code a spawned shell is given inline. Takes the text. Returns them.
pub fn spawned_shell_lines(text: &str) -> Result<Vec<String>, PatternError> {
    let capped: String = text.chars().take(MAX_SHELL_SCRIPT).collect();
    let mut out = Vec::new();
    for found in compiled(&SPAWN_STRING)?.find_all(&capped)? {
        let mut words: Vec<String> = found.group(2).map(str::to_string).into_iter().collect();
        let list = found.group(3).filter(|l| !l.is_empty()).or(found.group(4)).unwrap_or_default();
        for item in compiled(&QUOTED_ITEM)?.find_all(list)? {
            words.push(item.group(1).unwrap_or_default().to_string());
        }
        let command = words.join(" ");
        out.extend(shell_command_lines(&command)?);
        for code in shell_code_args(&command_words(&command)) {
            out.extend(shell_command_lines(&code)?);
        }
    }
    Ok(out)
}
