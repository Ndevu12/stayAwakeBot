//! The suspicious findings a fix leaves in the operator's checkout, told apart from the ones the base branch has.

use saw_model::finding::Finding;

/// How many suspicious findings a checkout holds, how many of them the base does not have, and the list a person reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuspiciousInCheckout {
    pub count: usize,
    /// None when the base was not read in full.
    pub not_on_base: Option<usize>,
    /// The review list of the ones the base's own list does not name.
    pub listed: String,
}

impl SuspiciousInCheckout {
    /// Say how many there are and whether the base has them too, None when there are none.
    pub fn sentence(&self, base: &str) -> Option<String> {
        let (noun, are) = if self.count == 1 { ("finding", "is") } else { ("findings", "are") };
        let counted = format!("{} suspicious (heuristic) {noun}", self.count);
        match self.not_on_base {
            _ if self.count == 0 => None,
            None => Some(format!("{counted} {are} in your checkout")),
            Some(0) => Some(format!("{counted} on '{base}' {are} in your checkout too")),
            Some(only_here) if only_here == self.count => Some(format!("{counted} {are} in your checkout and not on '{base}'")),
            Some(only_here) => Some(format!("{counted} {are} in your checkout, {only_here} of them not on '{base}'")),
        }
    }
}

/// Tell whether two findings are one, wherever its lines have moved to in the file.
fn same_finding(one: &Finding, other: &Finding) -> bool {
    let same_text = if one.evidence.is_some() { one.evidence == other.evidence } else { other.evidence.is_none() && one.line == other.line };
    one.path == other.path && one.signature_id == other.signature_id && one.commit_sha == other.commit_sha && same_text
}

/// The findings of a checkout that no finding of the base stands for, each of the base's standing for one.
pub(super) fn beyond_the_base<'f>(checkout: &[Finding], base: impl Iterator<Item = &'f Finding>) -> Vec<Finding> {
    let mut unmatched: Vec<&Finding> = base.collect();
    let mut beyond = Vec::new();
    for finding in checkout {
        match unmatched.iter().position(|other| same_finding(finding, other)) {
            Some(place) => drop(unmatched.remove(place)),
            None => beyond.push(finding.clone()),
        }
    }
    beyond
}
