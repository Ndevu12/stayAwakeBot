//! Names what a subcommand's options have git do that saw checks: run a program one names, write a
//! file one names, fetch, or take an option git does not.

use super::subcommand_options::{may_name, options_saw_checks, resolve};
use super::tables::table;

/// What a command's options have git do that saw checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedByOptions {
    RunsAProgram,
    WritesAFile,
    Fetches,
    /// An option git does not take, or a subcommand the stand-in does not run as typed.
    NotRead,
}

const KINDS: [NamedByOptions; 3] = [NamedByOptions::RunsAProgram, NamedByOptions::WritesAFile, NamedByOptions::Fetches];

/// Name what a subcommand's options, read the way git reads them up to `--`, have git do that saw
/// checks. None for a subcommand read by its own rule, and for options that name neither.
pub fn named_by_its_options(sub: &str, args: &[&str]) -> Option<NamedByOptions> {
    if table("subcommands_read_by_their_own_rule").contains(&sub) {
        return None;
    }
    if !table("subcommands_that_bring_no_files").contains(&sub) {
        return Some(NamedByOptions::NotRead);
    }
    let checked = options_saw_checks(sub);
    let Some(resolved) = resolve(sub, args) else {
        let written = args.iter().position(|arg| *arg == "--").map_or(args, |end| &args[..end]);
        return Some(first_named(written, &checked).unwrap_or(NamedByOptions::NotRead));
    };
    for (at, (name, _)) in resolved.options.iter().enumerate() {
        let next_word = resolved.value_in_the_next_word(at).filter(|value| !value.is_empty());
        let named = next_word.and_then(|value| first_named(&[value], &checked));
        if let Some((kind, _)) = KINDS.iter().zip(&checked).find(|(_, names)| names.contains(name)) {
            return Some(*kind);
        }
        if named.is_some() {
            return named;
        }
    }
    None
}

/// Name the first argument that may name an option that runs a program, writes a file or fetches.
fn first_named(args: &[&str], checked: &[Vec<String>; 3]) -> Option<NamedByOptions> {
    args.iter().find_map(|arg| KINDS.iter().zip(checked).find(|(_, names)| may_name(arg, names)).map(|(kind, _)| *kind))
}
