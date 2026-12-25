//! The vocabulary of a payload that is decoded and then run, and of a routine that wipes the home
//! folder: the names and tokens the analysis builds its patterns from, and the two small tests over
//! them. Data only; nothing here reads source.

use saw_utils::characters::{is_space, lowercase_text};

/// The calls that decode text into the bytes a dropper runs.
pub const DECODE_CALLS: [&str; 2] = ["atob", "Buffer.from"];
/// The encodings that make `Buffer.from` a decode.
pub const DECODE_ENCODINGS: [&str; 3] = ["base64", "hex", "base64url"];
/// The calls that build text from character codes.
pub const CHARCODE_DECODES: [&str; 2] = ["fromCharCode", "fromCodePoint"];

/// The calls that run their first argument as code.
pub const CODE_EVAL_SINKS: [&str; 6] = ["eval", "Function", "runInContext", "runInNewContext", "runInThisContext", "_compile"];
/// The calls that load their first argument as a module.
pub const MODULE_SINKS: [&str; 2] = ["import", "Worker"];
/// The calls that fetch what an address holds.
pub const NETWORK_CALLS: [&str; 19] = [
    "fetch", "axios", "axios.get", "axios.post", "axios.request", "got", "got.get", "needle", "needle.get", "superagent.get",
    "http.get", "https.get", "http.request", "https.request", "undici.request", "undici.fetch", "ky", "ky.get", "request",
];
/// The modules whose default export fetches what an address holds.
pub const NETWORK_MODULES: [&str; 12] =
    ["node-fetch", "cross-fetch", "isomorphic-fetch", "axios", "got", "needle", "superagent", "undici", "ky", "request", "http", "https"];
/// The calls that run code a value holds, past those that take it first.
pub const VM_RUNS: [&str; 4] = ["runInThisContext", "runInNewContext", "runInContext", "compileFunction"];
/// The child-process calls that run a command.
pub const CP_RUNNERS: [&str; 7] = ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"];
/// The modules that hold the child-process calls.
pub const CP_MODULES: [&str; 3] = ["child_process", "node:child_process", "shelljs"];
/// The packages that wrap the child-process calls.
pub const CP_WRAPPER_PACKAGES: [&str; 5] = ["cross-spawn", "execa", "child-process-promise", "child-process-ext", "zx"];
/// Every module that runs commands: the child-process modules and their wrappers.
pub const COMMAND_RUNNING_MODULES: [&str; 8] =
    ["child_process", "node:child_process", "shelljs", "cross-spawn", "execa", "child-process-promise", "child-process-ext", "zx"];

/// The programs whose command is the argument after a code flag rather than the first argument: the
/// shells, the runtimes, the script interpreters and the `env` wrapper.
pub const SHELL_INTERPRETERS: [&str; 22] = [
    "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "node", "deno", "bun", "python",
    "python2", "python3", "ruby", "perl", "php", "env",
];
/// The flags after which an interpreter takes its code.
pub const SHELL_CODE_FLAGS: [&str; 13] = ["-c", "/c", "/C", "/k", "/K", "-e", "--eval", "-p", "--print", "-r", "-Command", "-EncodedCommand", "-enc"];

/// How a decoded value reaches a sink: directly, through one assignment, through a string method or
/// through a concatenation or template.
pub const PROPAGATION_DIRECT: &str = "direct";
pub const PROPAGATION_ASSIGN_1HOP: &str = "assign-1hop";
pub const PROPAGATION_STRING_METHOD: &str = "string-method";
pub const PROPAGATION_CONCAT_TEMPLATE: &str = "concat-template";

/// The tokens of a reference to the home folder.
pub const HOME_ROOT_TOKENS: [&str; 11] =
    ["os.homedir", "homedir", "expanduser", "Path.home", "process.env.HOME", "process.env.USERPROFILE", "process.env.HOMEPATH", "$HOME", "${HOME}", "%USERPROFILE%", "~/"];
/// The tokens of a recursive walk or delete.
pub const RECURSIVE_TOKENS: [&str; 10] = ["recursive:true", "rimraf", "rm -rf", "rm -fr", "readdir", "readdirSync", "walk", "glob", "**", "find "];
/// The tokens of a delete.
pub const DELETE_TOKENS: [&str; 7] = ["unlink", "unlinkSync", "rmSync", "rmdirSync", "rmdir", "rimraf", "rm "];
/// The tokens of an overwrite.
pub const OVERWRITE_TOKENS: [&str; 8] = ["writeFileSync", "writeFile", "randomBytes", "randomFillSync", "createWriteStream", "shred", "dd if=/dev/urandom", "dd if=/dev/zero"];
/// The tokens of a dead-man's switch armed on a token or account check.
pub const DEADMAN_TOKENS: [&str; 7] = ["GITHUB_TOKEN", "NPM_TOKEN", "revoke", "unauthorized", "authenticat", "getUser", "createRepo"];

/// Tell whether a `Buffer.from` encoding turns text into bytes that are then run. Takes the
/// encoding, its quotes already stripped. Returns true for base64, hex and base64url.
pub fn is_decode_encoding(encoding: &str) -> bool {
    DECODE_ENCODINGS.contains(&lowercase_text(encoding.trim_matches(is_space)).as_str())
}

/// Tell whether a program is an interpreter whose command follows a code flag. Takes the program, a
/// string literal. Returns true for a known interpreter, named alone or as the last part of a path.
pub fn is_shell_interpreter(program: &str) -> bool {
    let program = lowercase_text(program.trim_matches(is_space).trim_matches(['"', '\'']));
    let tail = program.rsplit('/').next().unwrap_or_default();
    let tail = tail.rsplit('\\').next().unwrap_or_default();
    SHELL_INTERPRETERS.iter().any(|known| *known == program || *known == tail)
}
