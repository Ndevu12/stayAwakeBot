//! The obfuscation analysis: packed files and hunks, code that builds and runs code, character-code
//! arrays and escape-encoded payloads.

use saw_detect::obfuscation::exec_sink::{fold_string_concats, has_exec_sink, has_exec_sink_beyond_decoding, is_charcode_shuffler};
use saw_detect::obfuscation::{AnalysisError, analyze_delta, analyze_file, has_escape_run};

const BUILDS_AND_RUNS_CODE: &str = "code that builds and runs other code";
const CHARCODE_SHUFFLER: &str = "charcode/byte numeric-array literal (string shuffler)";
const ESCAPE_PAYLOAD: &str = concat!("dense escape-encoded byte payload (", "\\xNN/", "\\uNNNN run)");

/// A line of packed code: dense, unbroken and random.
fn packed_line(length: usize) -> String {
    let alphabet: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=;(){}[]._$,!".chars().collect();
    (0..length).map(|at| alphabet[(at * 37 + at / 7 + 11) % alphabet.len()]).collect()
}

/// A run of byte escapes that decodes to random bytes.
fn escape_run(count: usize) -> String {
    (0..count).map(|at| format!("{}x{:02x}", '\\', (at * 97 + 13) % 256)).collect()
}

#[test]
fn a_file_of_one_packed_line_is_packed_content() {
    let reason = analyze_file(&packed_line(600), ".js", false).expect("answers").expect("packed");
    assert!(reason.starts_with("packed/minified content (600-char line, 100% dense, "), "{reason}");
    assert!(reason.ends_with(" bits/char, 600-char unbroken run)"), "{reason}");
    assert_eq!(analyze_file(&packed_line(600), ".js", true), Ok(None));
}

#[test]
fn code_built_from_strings_and_run_is_named_whatever_the_line_shape() {
    let folded = concat!("const f = globalThis['ev' + 'al'];\n", "f(code);\n");
    assert_eq!(analyze_file(folded, ".js", true), Ok(Some(BUILDS_AND_RUNS_CODE.to_string())));
    let alias = concat!("const run = Func", "tion;\n", "run('return 1')();\n");
    assert_eq!(analyze_file(alias, ".ts", false), Ok(Some(BUILDS_AND_RUNS_CODE.to_string())));
    assert_eq!(analyze_file("// never call ev\u{61}l(x) here\nconst a = 1;\n", ".js", false), Ok(None));
}

#[test]
fn a_clone_through_its_constructor_counts_only_in_the_strict_check() {
    let clone = "const copy = new this['constructor'](a);\n";
    assert_eq!(has_exec_sink(clone, false), Ok(false));
    assert_eq!(has_exec_sink(clone, true), Ok(true));
}

#[test]
fn a_decode_counts_as_running_code_only_beside_a_command_runner() {
    let decoded = concat!("const s = at", "ob(x);\n");
    assert_eq!(has_exec_sink_beyond_decoding(decoded), Ok(false));
    let ran = concat!("const cp = require('child_", "process');\nconst s = at", "ob(x);\ncp.exec(s);\n");
    assert_eq!(has_exec_sink_beyond_decoding(ran), Ok(true));
    let pattern = concat!("const re = /a/;\nconst s = at", "ob(x);\nre.exec(s);\n");
    assert_eq!(has_exec_sink_beyond_decoding(pattern), Ok(false));
}

#[test]
fn a_numeric_array_turned_into_text_is_a_string_shuffler() {
    let codes = (60..72).map(|code: u32| code.to_string()).collect::<Vec<_>>().join(", ");
    let shuffler = format!("const k = [{codes}];\nString.from{}(...k);\n", "CharCode");
    assert_eq!(is_charcode_shuffler(&shuffler), Ok(true));
    assert_eq!(analyze_file(&shuffler, ".js", false), Ok(Some(CHARCODE_SHUFFLER.to_string())));
    assert_eq!(is_charcode_shuffler(&format!("const k = [{codes}];\n")), Ok(false));
}

#[test]
fn strings_joined_in_the_same_quotes_are_folded() {
    assert_eq!(fold_string_concats("'ev' + 'al' + 'x'").as_deref(), Ok("'evalx'"));
    assert_eq!(fold_string_concats("'a' + \"b\"").as_deref(), Ok("'a' + \"b\""));
}

#[test]
fn a_dense_run_of_byte_escapes_is_an_escape_payload() {
    let payload = format!("const p = \"{}\";\n", escape_run(64));
    assert_eq!(has_escape_run(&payload), Ok(true));
    assert_eq!(analyze_file(&payload, ".js", true), Ok(Some(ESCAPE_PAYLOAD.to_string())));
    assert_eq!(has_escape_run(&escape_run(40)), Ok(false));
}

#[test]
fn an_escape_past_the_last_code_point_stops_the_analysis_as_main_raises() {
    let past = format!("{}{}u{{110000}}", escape_run(60), '\\');
    assert_eq!(has_escape_run(&past), Err(AnalysisError::PastTheLastCodePoint(0x11_0000)));
}

#[test]
fn a_minified_random_hunk_added_to_a_formatted_file_is_named_against_it() {
    let hunk = format!("{}\n", packed_line(500));
    let reason = analyze_delta(&hunk, "const a = 1;\nmodule.exports = a;\n").expect("answers").expect("minified");
    assert!(reason.starts_with("minified+high-entropy hunk (500-char line, "), "{reason}");
    assert_eq!(analyze_delta(&hunk, &format!("{}\n", "x".repeat(300))), Ok(None));
    assert_eq!(analyze_delta("  \n", ""), Ok(None));
}

/// The largest file saw reads, in bytes.
const LARGEST_FILE: usize = 2_000_000;

/// Main's pattern takes time exponential in the comments when the call does not finish: forty
/// would take it days. Its answer once it finishes is no match, and a match where the call does.
#[test]
fn require_vm_behind_a_long_run_of_comments_gets_the_answer_mains_pattern_gives_once_it_finishes() {
    let unfinished = format!("require({}'x'){}", "/**/".repeat(40), "x".repeat(200));
    assert_eq!(has_exec_sink(&unfinished, true), Ok(false));
    assert_eq!(analyze_delta(&unfinished, ""), Ok(None));
    let finished = format!("require({}'vm').runInContext(code)", "/**/".repeat(40));
    assert_eq!(has_exec_sink(&finished, false), Ok(true));
    let long_comment = format!("require(/*{}*/'vm').runInContext(code)", "x".repeat(201));
    assert_eq!(has_exec_sink(&long_comment, false), Ok(false));
}

#[test]
fn escape_runs_one_short_of_a_payload_padded_to_the_largest_file_get_mains_answer() {
    let unit = format!("{}z", r"\x41".repeat(47));
    let text = unit.repeat(LARGEST_FILE / unit.len());
    assert!(text.len() <= LARGEST_FILE && text.len() + unit.len() > LARGEST_FILE);
    assert_eq!(has_escape_run(&text), Ok(false));
    assert_eq!(analyze_file(&text, ".js", false), Ok(None));
}
