//! The editor check grades each editor's settings file and names what it could not read.

use std::path::PathBuf;

use saw_domains::host::editor::{check_editors, check_settings_file, grade_settings, setting_for, AUTO_APPROVE, EDITORS_NOT_EXAMINED_ID};
use saw_domains::host::editors::{Editor, Found};
use saw_domains::host::models::{ids_of, SURFACE_UNREADABLE_ID};
use saw_platform::sandbox::Isolated;

const HARDENED: &str = r#"{
  "task.allowAutomaticTasks": "off",
  "security.workspace.trust.enabled": true,
  "security.workspace.trust.startupPrompt": "always",
  "security.workspace.trust.emptyWindow": false
}"#;

fn with_line(line: &str) -> String {
    HARDENED.replacen('{', &format!("{{\n  {line},"), 1)
}

#[test]
fn hardened_settings_raise_nothing_and_empty_settings_raise_every_default() {
    assert!(grade_settings(HARDENED, "VS Code").unwrap().is_empty());
    let issues = grade_settings("{}", "VS Code").unwrap();
    assert_eq!(ids_of(&issues), ["editor-autotasks-default", "editor-trust-not-asked", "editor-empty-window-trusted"]);
    assert_eq!(issues[0].title.as_str(), Some("VS Code automatic tasks are not explicitly disabled"));
    assert_eq!(issues[0].reference.as_ref().and_then(|reference| reference.as_str()), Some("https://saw-docs.ndevuspace.com/go/clean-audit/"));
}

#[test]
fn approving_everything_is_one_finding_and_names_no_reference() {
    for line in [r#""chat.tools.terminal.autoApprove": true"#, r#""chat.tools.terminal.autoApprove": {"/^.*$/": {"approve": true}, "rm": true}"#] {
        let issues = grade_settings(&with_line(line), "Cursor").unwrap();
        assert_eq!(ids_of(&issues), ["editor-autoapprove-all"]);
        assert_eq!(issues[0].reference, None);
    }
}

#[test]
fn risky_entries_are_named_past_a_nested_rule_and_a_brace_in_a_key() {
    let line = r#""chat.tools.terminal.autoApprove": {"npx": {"approve": true}, "ls {": true, "curl -s": true, "rm": false}"#;
    let issues = grade_settings(&with_line(line), "VSCodium").unwrap();
    assert_eq!(ids_of(&issues), ["editor-autoapprove-risky", "editor-autoapprove-commands"]);
    assert_eq!(issues[0].detail.as_str(), Some("An AI agent runs npx, curl -s unprompted."));
}

#[test]
fn unreadable_settings_and_unmodelled_editors_leave_the_answer_unknown() {
    let sandbox = Isolated::new("host-editor").unwrap();
    let readable = sandbox.file("Code/User/settings.json", HARDENED.as_bytes()).unwrap();
    let missing = sandbox.path("Cursor/User/settings.json").unwrap();
    let listed_unreadable = PathBuf::from("/listed/unreadable.json");
    let editors = vec![Editor { name: "VS Code".to_string(), settings: readable.clone() }, Editor { name: "Cursor".to_string(), settings: missing.clone() }];
    let found = Found { editors, unreadable: vec![listed_unreadable], not_modelled: vec!["Zed".to_string()] };
    let issues = check_editors(&found).unwrap();
    assert_eq!(ids_of(&issues), [SURFACE_UNREADABLE_ID, EDITORS_NOT_EXAMINED_ID]);
    assert!(issues[0].detail.with_surrogates_replaced().contains(&format!("/listed/unreadable.json; {}.", missing.display())));
    assert!(check_settings_file(&readable).unwrap().is_empty());
    let invalid_utf8 = sandbox.file("Other/settings.json", b"{\"task.allowAutomaticTasks\": \"o\xffn\"}").unwrap();
    let issues = check_settings_file(&invalid_utf8).unwrap();
    assert_eq!(issues[0].title.as_str(), Some("This editor automatic tasks are enabled"));
}

#[test]
fn every_finding_names_the_setting_that_answers_it() {
    assert_eq!(setting_for("editor-autotasks-on").map(|setting| setting.correct), Some(Some("\"off\"")));
    assert_eq!(setting_for("editor-autoapprove-risky"), Some(AUTO_APPROVE));
    assert_eq!(setting_for("unlisted"), None);
}
