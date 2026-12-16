//! A risky standing approval is withdrawn only where the change reads back, recorded, and put back from the record.

use std::fs;

use saw_act::agent_approvals::{put_in_place, take_back, AgentFormat, AgentHere, AgentRules, Grants, PassStopped};
use saw_model::agent_approvals::AgentState;
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::Isolated;

/// Rules that find one agent and withdraw every rule naming `rm`.
struct RmIsRisky {
    agent: AgentHere,
}

fn allowed(text: &str) -> Option<Vec<String>> {
    let list = text.split_once('[')?.1.split_once(']')?.0;
    Some(list.split(',').map(|rule| rule.trim().trim_matches('"').to_string()).filter(|rule| !rule.is_empty()).collect())
}

impl AgentRules for RmIsRisky {
    fn standings(&self) -> Result<Vec<Grants>, PassStopped> {
        let text = fs::read_to_string(&self.agent.config).map_err(|error| PassStopped(error.to_string()))?;
        Ok(vec![Grants { agent: self.agent.clone(), approved: allowed(&text).unwrap_or_default(), asks_nothing: false, unsandboxed: false }])
    }
    fn approved_in(&self, _agent: &AgentHere, text: &str) -> Option<Vec<String>> {
        allowed(text)
    }
    fn values_of(&self, _agent: &AgentHere, _text: &str, _key: &str) -> Option<Vec<String>> {
        Some(Vec::new())
    }
    fn withdraws(&self, rule: &str) -> Result<bool, PassStopped> {
        Ok(rule.contains("rm"))
    }
}

const RISKY: &str = "{\"allow\": [\"Bash(ls)\", \"Bash(rm:*)\"]}\n";

#[test]
fn a_risky_rule_is_withdrawn_recorded_and_put_back() {
    let sandbox = Isolated::new("agent-approvals").unwrap();
    let config = sandbox.file("home/.claude/settings.json", RISKY.as_bytes()).unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    let rules = RmIsRisky { agent: AgentHere { name: "Claude Code".into(), config: config.clone(), format: AgentFormat::Json } };
    let done = put_in_place(&rules, &stores).unwrap();
    assert_eq!(done.outcomes[0].state, AgentState::Withdrawn);
    assert_eq!(done.outcomes[0].detail, "Bash(rm:*)");
    assert_eq!(fs::read_to_string(&config).unwrap(), "{\"allow\": [\"Bash(ls)\"]}\n");
    assert!(fs::read_to_string(stores.agent_approvals()).unwrap().contains("\"rules\": [\"Bash(rm:*)\"]"));
    assert_eq!(put_in_place(&rules, &stores).unwrap().outcomes[0].state, AgentState::AlreadySafe);
    let back = take_back(&stores).unwrap();
    assert!(back.done());
    assert_eq!(fs::read_to_string(&config).unwrap(), "{\"allow\": [\n    \"Bash(rm:*)\",\"Bash(ls)\"]}\n");
    assert_eq!(fs::read_to_string(stores.agent_approvals()).unwrap(), "{\"version\": 1, \"entries\": []}");
}

#[cfg(unix)]
#[test]
fn a_configuration_behind_a_link_is_not_written() {
    let sandbox = Isolated::new("agent-approvals-link").unwrap();
    let real = sandbox.file("dotfiles/settings.json", RISKY.as_bytes()).unwrap();
    let config = sandbox.path("home/.claude/settings.json").unwrap();
    std::os::unix::fs::symlink(&real, &config).unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    let rules = RmIsRisky { agent: AgentHere { name: "Claude Code".into(), config, format: AgentFormat::Json } };
    let done = put_in_place(&rules, &stores).unwrap();
    assert_eq!(done.outcomes[0].state, AgentState::NotWritten);
    assert!(!done.settled());
    assert_eq!(fs::read_to_string(&real).unwrap(), RISKY);
}

#[test]
fn a_record_that_cannot_be_read_is_never_acted_on() {
    let sandbox = Isolated::new("agent-approvals-record").unwrap();
    let stores = Stores::new(sandbox.sandbox().env());
    fs::create_dir_all(stores.agent_approvals().parent().unwrap()).unwrap();
    fs::write(stores.agent_approvals(), "{not json").unwrap();
    let back = take_back(&stores).unwrap();
    assert!(back.unreadable_record && !back.done());
    assert_eq!(fs::read_to_string(stores.agent_approvals()).unwrap(), "{not json");
}
