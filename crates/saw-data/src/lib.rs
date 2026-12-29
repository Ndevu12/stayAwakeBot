//! The data the saw programs carry, each the text of one file under `data/`, and the instructions
//! `saw mcp` gives agents, which live with the rest of the agent guidance.

/// The signature database saw scans with when none other is named.
pub const SIGNATURES: &str = include_str!("../data/signatures.yml");

/// The staging kits the host checks know, as their manifests read.
pub const STAGING_KITS: &str = include_str!("../data/staging_kits.yml");

/// The shell port programs the Erlang VM runs for itself, and the processes that start them.
pub const ERLANG_PORT_PROGRAMS: &str = include_str!("../data/erlang_port_programs.yml");

/// The options each git subcommand takes.
pub const GIT_SUBCOMMAND_OPTIONS: &str = include_str!("../data/git_subcommand_options.json");

/// How a git command line reads: its subcommands, its global options, and the settings that name
/// commands or run nothing.
pub const GIT_RUNS_DIRECTLY: &str = include_str!("../data/git_runs_directly.json");

/// The git configuration keys whose value git executes.
pub const GIT_EXEC_KEYS: &str = include_str!("../data/git_exec_keys.json");

/// The options `git pull` passes on to the commands it runs.
pub const GIT_PULL_FORWARDS: &str = include_str!("../data/git_pull_forwards.json");

/// What each hook manager runs or reads.
pub const GIT_HOOK_MANAGERS: &str = include_str!("../data/git_hook_managers.json");

/// What `saw mcp` tells every agent that connects.
pub const MCP_INSTRUCTIONS: &str = include_str!("../../../agent-guidance/governed-git/mcp-instructions.txt");

/// The tools `saw mcp` offers.
pub const MCP_TOOLS: &str = include_str!("../data/mcp_tools.json");

/// The gate workflow `saw guard` writes, each `<name>` to be filled in.
pub const WRITTEN_GATE_WORKFLOW: &str = include_str!("../data/written_gate.yml");

/// The character rules the text readers follow.
pub const CHARACTERS: &str = include_str!("../data/characters.txt");

/// Unicode's canonical normalization data, by which paths are composed and decomposed.
pub const NORMALIZATION: &str = include_str!("../data/normalization.txt");

/// The Unicode character names.
pub const CHARACTER_NAMES: &str = include_str!("../data/character_names.txt");

/// The HTML character references.
pub const HTML_ENTITIES: &str = include_str!("../data/html_entities.txt");
