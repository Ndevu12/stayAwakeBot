//! The taint analysis: a payload decoded and then run, a wipe of the home folder, code built and run
//! at run time, the scrubbed views and the vocabulary they are built from.

use saw_detect::source_text::shannon;
use saw_detect::taint::vocabulary::{is_decode_encoding, is_shell_interpreter};
use saw_detect::taint::{detect_destructive, detect_dropper, has_corroborated_dynamic_exec, scrubbed};

const RUN_AS_SHELL_COMMAND: &str = "base64/hex decoded and run as a shell command (sh/bash/cmd/powershell -c)";
const DECODED_AND_RUN: &str = "encoded code that is decoded and run";
const HOME: &str = concat!("o", "s.homedir()");

/// A base64 blob that reads as random: every symbol of the alphabet, in a stride.
fn blob() -> String {
    let alphabet: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".chars().collect();
    (0..200).map(|at| alphabet[(at * 37 + 11) % 64]).collect()
}

#[test]
fn a_payload_decoded_into_a_shell_flag_is_a_dropper() {
    let nested = format!("spawn('sh', ['-c', Buffer.from('{}', 'base64').toString()]);\n", blob());
    assert_eq!(detect_dropper(&nested), Ok(Some(RUN_AS_SHELL_COMMAND)));
    let inline = format!("const d = atob('{}');\nexecSync('bash -c ' + d);\n", blob());
    assert_eq!(detect_dropper(&inline), Ok(Some(RUN_AS_SHELL_COMMAND)));
}

#[test]
fn a_decoded_variable_that_is_run_is_a_dropper_only_beside_a_baked_blob() {
    let baked = format!("const d = Buffer.from('{}', 'base64');\nexecSync(d);\n", blob());
    assert_eq!(detect_dropper(&baked), Ok(Some(DECODED_AND_RUN)));
    assert_eq!(detect_dropper("const d = Buffer.from(input, 'base64');\nexecSync(d);\n"), Ok(None));
}

#[test]
fn a_name_taken_again_as_a_parameter_is_another_variable() {
    let collision = format!("const d = Buffer.from('{}', 'base64');\nfunction run(d) {{ spawn('sh', ['-c', d]); }}\n", blob());
    assert_eq!(detect_dropper(&collision), Ok(None));
}

#[test]
fn positions_past_characters_outside_ascii_are_counted_as_characters() {
    let shell = format!("// \u{e9}\u{2192}\u{65e5}\nconst d = atob('{}');\nconst note = '\u{e9}\u{e9}\u{1f600}';\nspawn('sh', ['-c', d]);\n", blob());
    assert_eq!(detect_dropper(&shell), Ok(Some(RUN_AS_SHELL_COMMAND)));
}

#[test]
fn a_recursive_delete_of_home_is_a_wipe() {
    let wipe = detect_destructive(&format!("const os = require('os');\n{}({HOME});\n", concat!("r", "imraf"))).expect("answers").expect("a wipe");
    assert!(!wipe.secure && !wipe.gated);
    assert_eq!(wipe.reason, "destructive intent: recursively walks the user's home directory and DELETES files (recoverable — image the disk before use)");
}

#[test]
fn an_overwrite_makes_the_wipe_secure_and_a_disabled_flag_gates_it() {
    let text = format!("const selfDestruct = false;\nfs.writeFileSync(f, z);\nfs.{}({HOME}, {{ recursive: true }});\n", concat!("r", "mSync"));
    let wipe = detect_destructive(&text).expect("answers").expect("a wipe");
    assert!(wipe.secure && wipe.gated);
    assert!(wipe.reason.starts_with("destructive intent: contains a routine that recursively walks the user's home directory and OVERWRITES-then-deletes"));
}

#[test]
fn a_long_padded_word_neither_hides_a_wipe_nor_outlasts_the_search() {
    let padded = format!("{} ~\n{}", concat!("rm -", "rf"), "wipe".repeat(6000));
    let wipe = detect_destructive(&padded).expect("answers").expect("a wipe");
    assert!(!wipe.gated);
    let gated = format!("{} ~\n{}_wipe = false\n", concat!("rm -", "rf"), "x".repeat(30000));
    assert!(detect_destructive(&gated).expect("answers").expect("a wipe").gated);
}

#[test]
fn a_find_that_removes_only_files_of_one_name_is_not_a_wipe() {
    assert_eq!(detect_destructive(concat!("fi", "nd ~ -type f -name .DS_Store -delete\n")), Ok(None));
    assert!(detect_destructive(concat!("fi", "nd ~ -type f -delete\n")).expect("answers").is_some());
}

#[test]
fn a_name_bound_to_home_is_home_until_it_is_bound_again() {
    let bound = format!("const h = {HOME};\n{}(h);\n", concat!("r", "imraf"));
    assert!(detect_destructive(&bound).expect("answers").is_some());
    let rebound = format!("let h = {HOME};\nh = './dist';\n{}(h);\n", concat!("r", "imraf"));
    assert_eq!(detect_destructive(&rebound), Ok(None));
}

#[test]
fn a_data_module_import_always_runs_built_code_and_a_bare_import_only_for_the_strict_gate() {
    let data_import = "import('data:text/javascript;base64,QUFB');";
    assert_eq!(has_corroborated_dynamic_exec(data_import, false), Ok(true));
    assert_eq!(has_corroborated_dynamic_exec("import(url);", false), Ok(false));
    assert_eq!(has_corroborated_dynamic_exec("import(url);", true), Ok(true));
    assert_eq!(has_corroborated_dynamic_exec("// import(url);", true), Ok(false));
}

#[test]
fn the_scrub_blanks_comments_and_strings_and_keeps_every_position() {
    assert_eq!(scrubbed("a = '\u{e9}x' // c\nb", true), "a = '  '     \nb");
    assert_eq!(scrubbed("a = '\u{e9}x' // c\nb", false), "a = '\u{e9}x'     \nb");
    assert_eq!(scrubbed("`k${'v'}/* c */`", true), "`k${' '}/* c */`");
    assert_eq!(scrubbed("x /* a\nb", true), "x     \nb");
}

#[test]
fn interpreters_and_decode_encodings_are_read_as_main_reads_them() {
    assert!(is_shell_interpreter("/opt/homebrew/bin/bash") && is_shell_interpreter(" 'PowerShell' ") && is_shell_interpreter("C:\\x\\cmd.exe"));
    assert!(!is_shell_interpreter("git") && !is_shell_interpreter("convert"));
    assert!(is_decode_encoding(" HEX ") && is_decode_encoding("base64url") && !is_decode_encoding("utf8"));
}

#[test]
fn entropy_is_measured_in_bits_per_character() {
    assert_eq!(shannon(""), 0.0);
    assert_eq!(shannon("aaaa"), 0.0);
    assert_eq!(shannon("ab\u{e9}\u{1f600}"), 2.0);
}

/// Main's dynamic-exec patterns take time exponential in the comments before what is loaded when
/// the rest does not follow: forty would take main days. Its answer once it finishes is the one
/// a short run gets, whatever the number of comments.
#[test]
fn imports_behind_a_long_run_of_comments_get_the_answer_mains_patterns_give_once_they_finish() {
    let comments = "/**/".repeat(40);
    let unfinished = format!("`import({comments}'`");
    assert_eq!(has_corroborated_dynamic_exec(&unfinished, false), Ok(false));
    assert_eq!(has_corroborated_dynamic_exec(&unfinished, true), Ok(false));
    let built = format!("`import({comments}x` data:");
    assert_eq!(has_corroborated_dynamic_exec(&built, false), Ok(false));
    assert_eq!(has_corroborated_dynamic_exec(&built, true), Ok(true));
    let data_module = format!("import({comments}'data:text/javascript;base64,QUFB')");
    assert_eq!(has_corroborated_dynamic_exec(&data_module, false), Ok(true));
    let decoded = format!("require({comments}'child_process').execSync(at{}(x))", "ob");
    assert_eq!(has_corroborated_dynamic_exec(&decoded, false), Ok(true));
}

/// Main's variable tail tries the square of the spaces after a name under every head that reaches
/// them: at 51,000 spaces main takes minutes to name this dropper. The spaces change nothing.
#[test]
fn a_decoded_variable_handed_to_a_shell_behind_long_spaces_is_a_dropper() {
    for spaces in [20, 60_000] {
        let text = format!(
            "const x = at{}(y);\nvar b = \"{}\";\n{}'-c',z{};\nrun(['sh', '-c', x]);\n",
            "ob",
            blob(),
            "['sh',".repeat(14),
            " ".repeat(spaces)
        );
        assert_eq!(detect_dropper(&text), Ok(Some(RUN_AS_SHELL_COMMAND)));
    }
}
