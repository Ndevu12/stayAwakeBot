//! Command lines resolve to what they run as main resolves them.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::{Invocation, resolve_invocation};

fn resolved(argv: &[&str]) -> Invocation {
    resolve_invocation(&argv.iter().map(|word| SurrogateText::from(*word)).collect::<Vec<SurrogateText>>())
}

fn runs(interpreter: &str, shell: bool, path: Option<&str>, code: &[&str], stdin: bool) -> Invocation {
    Invocation {
        interpreter: Some(SurrogateText::from(interpreter)),
        is_posix_shell: shell,
        payload_path: path.map(SurrogateText::from),
        code_args: code.iter().map(|arg| SurrogateText::from(*arg)).collect(),
        reads_stdin: stdin,
    }
}

#[test]
fn wrappers_options_and_subcommands_are_looked_through() {
    assert_eq!(resolved(&["sudo", "-u", "me", "env", "A=1", "node", "x.js"]), runs("node", false, Some("x.js"), &[], false));
    assert_eq!(resolved(&["/opt/.x/env", "y"]), runs("/opt/.x/env", false, Some("/opt/.x/env"), &[], false));
    assert_eq!(resolved(&["deno", "run", "-A", "main.ts"]), runs("deno", false, Some("main.ts"), &[], false));
    assert_eq!(resolved(&["bun", "--cwd", "d", "s.ts"]), runs("bun", false, Some("s.ts"), &[], false));
    assert_eq!(resolved(&["Node.EXE", "a.woff2"]), runs("Node.EXE", false, Some("a.woff2"), &[], false));
}

#[test]
fn inline_code_modules_and_standard_input_name_no_file() {
    assert_eq!(resolved(&["bash", "-lc", "echo hi"]), runs("bash", true, None, &["echo hi"], false));
    assert_eq!(resolved(&["deno", "eval", "1+1"]), runs("deno", false, None, &["1+1"], false));
    assert_eq!(resolved(&["python3.12", "-m", "http.server"]), runs("python3.12", false, None, &[], false));
    assert_eq!(resolved(&["sh", "-s"]), runs("sh", true, None, &[], true));
    assert_eq!(resolved(&["-x"]), Invocation::default());
    assert_eq!(resolved(&["nice"]), Invocation::default());
}
