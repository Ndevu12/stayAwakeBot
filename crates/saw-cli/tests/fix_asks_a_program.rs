#![cfg(unix)]
//! `saw fix --ask=jsonl` puts the files a payload's commit added to a program, one JSON line per question on the
//! error stream, asks again after a line that is not an answer and gives up when the input ends.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use saw_platform::programs::{Asker, FolderAsker};
use saw_platform::sandbox::Isolated;
use support::kept::Home;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const FIX_BRANCH: &str = "security/auto-clean-main";

/// The loader sample saw confirms, its start written backwards and every piece joined at run time.
fn payload() -> String {
    let start: String = "'=]'!'[labolg".chars().rev().collect();
    let pieces = [start.as_str(), "inert';", "var _$_", "1e42= 'inert';", "func", "tion s", "fL(w){return w}; var x =s", "fL(\"inert\"); ", "glo", "bal[_$_", "1e42[0]]= req", "uire;", "String.from", "CharCode(127);"];
    format!("const config = {{ plugins: [] }};\nexport default config;{}{}/* inert padding */\n", pieces.concat(), " ".repeat(2100))
}

/// The ignore-file sample saw takes out, its start written backwards and every piece joined at run time.
fn ignored_sample() -> String {
    let start: String = "_hcnarb".chars().rev().collect();
    ["node_modules\n", start.as_str(), "structure.json\n", "temp_auto", "_push.bat\n", "temp_inter", "active_push.bat\n"].concat()
}

/// A repository whose second commit brought the payload and a helper file beside it.
fn delivered_beside(name: &str) -> (Home, PathBuf) {
    let home = Home::new(Isolated::new(name).unwrap());
    let repo = home.repository("project");
    std::fs::write(repo.join("postcss.config.mjs"), payload()).unwrap();
    std::fs::write(repo.join(".gitignore"), ignored_sample()).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/helper.js"), "module.exports = 1;\n").unwrap();
    home.real(&repo, &["add", "."]);
    home.real(&repo, &["commit", "-q", "-m", "delivery"]);
    (home, repo)
}

/// Run `saw fix` with these options and this input, giving all it wrote to its error stream.
fn fix_reading(home: &Home, repo: &Path, options: &[&str], input: &str) -> String {
    let asker = FolderAsker { folder: repo.to_path_buf(), environment: home.variables().into_iter().collect(), input: Some(input.as_bytes().to_vec()), timeout: Duration::from_secs(120) };
    let argv: Vec<String> = [SAW, "fix"].iter().chain(options).chain(&["."]).map(|arg| arg.to_string()).collect();
    let done = asker.ask(&argv).expect("saw fix ran and finished in time");
    String::from_utf8_lossy(&done.stderr).into_owned()
}

/// Tell whether the fix branch holds the helper file.
fn fix_branch_holds_the_helper(home: &Home, repo: &Path) -> bool {
    let listed = support::run_in(&home.git, &["ls-tree", "--name-only", FIX_BRANCH, "src/helper.js"], repo, &home.variables());
    String::from_utf8_lossy(&listed.stdout).trim() == "src/helper.js"
}

fn asked(said: &str) -> usize {
    said.matches("{\"event\": \"ask\", \"schema_version\": 1").count()
}

#[test]
fn a_line_that_is_not_an_answer_is_asked_again_three_times_then_given_up() {
    let (home, repo) = delivered_beside("fix-ask-not-an-answer");
    let said = fix_reading(&home, &repo, &["--ask=jsonl"], "not json\n{\"id\": \"another\", \"action\": \"keep\"}\n{\"action\": \"keep\"}\n");
    assert_eq!(asked(&said), 3, "{said}");
    assert!(fix_branch_holds_the_helper(&home, &repo), "{said}");
}

#[test]
fn answers_that_end_leave_the_question_asked_once() {
    let (home, repo) = delivered_beside("fix-ask-ended");
    let said = fix_reading(&home, &repo, &["--ask=jsonl"], "");
    assert_eq!(asked(&said), 1, "{said}");
    assert!(said.contains("\"files\": [{\"path\": \"src/helper.js\""), "{said}");
    assert!(fix_branch_holds_the_helper(&home, &repo), "{said}");
}

#[test]
fn without_ask_no_question_is_written() {
    let (home, repo) = delivered_beside("fix-ask-not-asked");
    let said = fix_reading(&home, &repo, &[], "");
    assert_eq!(asked(&said), 0, "{said}");
    assert!(said.contains("1 file(s) added in the same commit as the malware"), "{said}");
}
