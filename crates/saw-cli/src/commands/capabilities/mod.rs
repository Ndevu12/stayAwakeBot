//! `saw capabilities`: the command line it accepts and what this saw supports, for a program that
//! runs it.

mod features;

use std::io::{self, Write};

use saw_model::documents::capabilities::{CapabilitiesDocument, Platform, Programs};
use saw_model::documents::schema_versions::schema_version_of;
use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::processes::platform_name;
use saw_ui::live_output::Typewriter;
use saw_utils::json::ordered::Ordered;
use saw_utils::json::writing::{to_string, Style};

use crate::arguments::{Command, Opt, Parsed};
use crate::commands::govern::standin_program::installed_standin;
use crate::commands::shared_options::{self, live_output_for};
use features::documents_and_features;

/// Return the `capabilities` command.
pub fn command() -> Command {
    Command {
        name: "capabilities",
        help: Some("what this saw supports, for tools that run it"),
        description: "Print this saw's version, the schema version of each JSON document it prints, and the features it has. A program that runs saw reads this instead of comparing version numbers. Offline and read-only.",
        examples: &[
            ("saw capabilities --json", "for a program to read"),
            ("saw capabilities", "the same, for a person"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        ..Command::default()
    }
}

/// Tell whether saw's commands run on a platform, by the name saw writes for it.
fn runs_on(platform: &str) -> bool {
    platform == "darwin" || platform.starts_with("linux") || platform.starts_with("win")
}

/// Describe what this saw supports: its release, each JSON document the command tree prints with
/// its schema version, the features, the platform and where the git stand-in is installed.
pub fn capabilities(root: &Command, environment: &Environment) -> CapabilitiesDocument {
    let (documents, features) = documents_and_features(root);
    let os = platform_name();
    CapabilitiesDocument {
        schema_version: schema_version_of("capabilities").unwrap_or_default(),
        version: RELEASE.into(),
        schema_versions: Ordered(documents),
        features,
        platform: Platform { os: os.into(), supported: runs_on(os) },
        programs: Programs { git_standin: installed_standin(environment).map(|standin| standin.display().to_string()) },
    }
}

/// Lay out the capabilities for a person to read.
fn capabilities_text(held: &CapabilitiesDocument) -> String {
    let supported = if held.platform.supported { "" } else { " (not supported)" };
    let mut lines = vec![format!("saw {} on {}{supported}", held.version, held.platform.os), "JSON documents and their schema versions:".to_string()];
    lines.extend(held.schema_versions.0.iter().map(|(document, version)| format!("  {document:<14}{version}")));
    lines.push(format!("Features: {}", held.features.join(", ")));
    lines.push(format!("Git stand-in: {}", held.programs.git_standin.as_deref().unwrap_or("not installed")));
    lines.join("\n")
}

/// Print what the commands this build runs support, as JSON or for a person to read.
pub fn run(parsed: &Parsed, root: &Command, environment: &Environment, output_is_terminal: bool, out: &mut dyn Write) -> io::Result<u8> {
    let held = capabilities(root, environment);
    if parsed.flag("json") {
        writeln!(out, "{}", to_string(&held, Style::INDENTED).map_err(io::Error::other)?)?;
        return Ok(0);
    }
    Typewriter::new(out, live_output_for(parsed, environment, output_is_terminal)).report(&capabilities_text(&held))?;
    Ok(0)
}
