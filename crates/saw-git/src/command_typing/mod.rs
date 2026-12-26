//! Reads git's own command line: the folder a command acts on, its subcommand after aliases, the
//! settings and repository it names, and whether saw's git stand-in runs it as typed.

pub mod bundle_to_the_output;
pub mod command_line;
pub mod config_and_init;
pub mod destinations;
pub mod folders_named;
pub mod git_reads;
pub mod named_by_options;
pub mod runs_directly;
pub mod subcommand_options;
pub mod tables;
pub mod text_environment;
pub mod typed_command;

use std::collections::HashMap;

/// The environment a command runs in, by variable name.
pub type Environment = HashMap<String, String>;
