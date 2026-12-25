//! Reads a `git bundle create` that writes its bundle to standard output.

use super::subcommand_options::resolve;

const BUNDLE_CREATE: &str = "bundle create";
const TO_THE_OUTPUT: &str = "-";

/// Give the revision arguments of a `git bundle create` that writes to standard output, from the
/// arguments after `bundle`. None for one that writes a file or that saw cannot read.
pub fn revisions_of_a_bundle_to_the_output(args: &[&str]) -> Option<Vec<String>> {
    let (first, rest) = args.split_first()?;
    if *first != "create" {
        return None;
    }
    let mut words = resolve(BUNDLE_CREATE, rest)?.words.into_iter();
    (words.next()? == TO_THE_OUTPUT).then(|| words.collect())
}
