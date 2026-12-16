//! The agents check's knowledge of agent configurations, handed to the agent approvals pass.

use saw_act::agent_approvals::{AgentFormat, AgentHere, AgentRules, Grants, PassStopped};
use saw_domains::host::agents::{installed, matches_anything, parsed, standing_of, standings, values_under, Agent, ConfigFormat, KNOWN_AGENTS};
use saw_domains::host::risky_commands::named_in;
use saw_platform::env::Environment;

/// The agents check, reading this machine's agents from one environment.
pub struct AgentCheck<'a> {
    pub environment: &'a Environment,
}

fn graded(agent: &AgentHere) -> Agent {
    let format = match agent.format {
        AgentFormat::Json => ConfigFormat::Json,
        AgentFormat::Toml => ConfigFormat::Toml,
    };
    Agent { name: agent.name.clone(), config: agent.config.clone(), format }
}

impl AgentRules for AgentCheck<'_> {
    fn standings(&self) -> Result<Vec<Grants>, PassStopped> {
        let found = installed(KNOWN_AGENTS, &self.environment.home());
        let (held, _unreadable) = standings(&found).map_err(|stopped| PassStopped(stopped.message))?;
        Ok(held
            .into_iter()
            .map(|standing| {
                let format = match standing.agent.format {
                    ConfigFormat::Json => AgentFormat::Json,
                    ConfigFormat::Toml => AgentFormat::Toml,
                };
                Grants {
                    agent: AgentHere { name: standing.agent.name, config: standing.agent.config, format },
                    approved: standing.approved,
                    asks_nothing: standing.asks_nothing,
                    unsandboxed: standing.unsandboxed,
                }
            })
            .collect())
    }

    fn approved_in(&self, agent: &AgentHere, text: &str) -> Option<Vec<String>> {
        standing_of(&graded(agent), text).ok().flatten().map(|standing| standing.approved)
    }

    fn values_of(&self, agent: &AgentHere, text: &str, key: &str) -> Option<Vec<String>> {
        parsed(&graded(agent), text).ok().flatten().map(|data| values_under(&data, &[key]))
    }

    fn withdraws(&self, rule: &str) -> Result<bool, PassStopped> {
        Ok(!named_in(rule)?.is_empty() || matches_anything(rule))
    }
}
