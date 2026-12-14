//! What a coding agent on the host may run without asking, graded from fixture homes.

use saw_domains::host::agents::{check_agents, installed, KNOWN_AGENTS};
use saw_domains::host::models::ids_of;
use saw_domains::host::risky_commands::{invoked_by, named_in};
use saw_platform::sandbox::Isolated;

#[test]
fn a_standing_rule_names_the_command_it_lets_run() {
    assert_eq!(invoked_by("Bash(npm install:*)").unwrap().as_deref(), Some("npm"));
    assert_eq!(invoked_by("Bash(FOO=1 /usr/bin/rm -rf:*)").unwrap().as_deref(), Some("rm"));
    assert_eq!(invoked_by("npx:*").unwrap().as_deref(), Some("npx"));
    assert_eq!(invoked_by("Bash()").unwrap(), None);
    assert_eq!(named_in("Read(*)").unwrap(), None);
    assert_eq!(named_in("Bash(\"ssh\" host)").unwrap().as_deref(), Some("ssh"));
}

#[test]
fn an_agent_that_asks_nothing_and_one_approving_risky_commands_are_both_reported() {
    let isolated = Isolated::new("agents-found").unwrap();
    isolated.file("home/.claude/settings.json", br#"{"permissions": {"allow": ["Bash(curl:*)", "Bash(ssh:*)"], "defaultMode": "bypassPermissions"}}"#).unwrap();
    isolated.file("home/.codex/config.toml", b"approval_policy = \"never\"\n").unwrap();
    let home = isolated.sandbox().env().home();
    let issues = check_agents(&installed(KNOWN_AGENTS, &home)).unwrap();
    assert_eq!(ids_of(&issues), ["agent-runs-without-asking", "agent-approves-risky-commands"]);
    assert_eq!(issues[0].title, "Claude Code, Codex runs commands without asking");
    assert_eq!(issues[1].detail, "Standing approval covers curl, ssh.");
    assert_eq!(issues[1].reference.as_deref(), Some("https://saw-docs.ndevuspace.com/go/clean-audit/"));
}

#[test]
fn a_nested_mode_setting_and_a_match_anything_rule_count_as_asking_nothing() {
    let isolated = Isolated::new("agents-nested").unwrap();
    isolated.file("home/.cursor/cli-config.json", br#"{"approvalMode": {"mode": "Never"}}"#).unwrap();
    isolated.file("home/.claude/settings.json", br#"{"x": [{"allow": [" Bash(*) "]}]}"#).unwrap();
    let issues = check_agents(&installed(KNOWN_AGENTS, &isolated.sandbox().env().home())).unwrap();
    assert_eq!(issues[0].title, "Claude Code, Cursor runs commands without asking");
}

#[test]
fn a_configuration_that_cannot_be_read_leaves_the_host_unknown() {
    let isolated = Isolated::new("agents-unreadable").unwrap();
    let broken = isolated.file("home/.claude/settings.local.json", b"\xef\xbb\xbf{}").unwrap();
    isolated.file("home/.claude/settings.json", b"{\"allow\": [\"\xff\"]}").unwrap();
    let issues = check_agents(&installed(KNOWN_AGENTS, &isolated.sandbox().env().home())).unwrap();
    assert_eq!(ids_of(&issues), ["persistence-surface-unverified"]);
    assert!(issues[0].detail.contains(&broken.display().to_string()));
}

#[test]
fn a_configuration_nested_past_main_recursion_stops_the_check() {
    let isolated = Isolated::new("agents-deep").unwrap();
    let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    isolated.file("home/.claude/settings.json", deep.as_bytes()).unwrap();
    let stopped = check_agents(&installed(KNOWN_AGENTS, &isolated.sandbox().env().home())).unwrap_err();
    assert_eq!(stopped.kind, "RecursionError");
}

#[test]
fn a_host_with_quiet_agents_or_none_is_clean() {
    let isolated = Isolated::new("agents-quiet").unwrap();
    let home = isolated.sandbox().env().home();
    assert!(check_agents(&installed(KNOWN_AGENTS, &home)).unwrap().is_empty());
    isolated.file("home/.codex/config.toml", b"approval_policy = \"on-request\"\n").unwrap();
    assert_eq!(installed(KNOWN_AGENTS, &home).len(), 1);
    assert!(check_agents(&installed(KNOWN_AGENTS, &home)).unwrap().is_empty());
}
