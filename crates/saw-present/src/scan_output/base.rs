//! Says whether a finding was in the base of `saw scan --base` or the change brings it.

use saw_model::documents::scan::Finding;

/// Say where a finding stands beside the base, None for a run that compared with none.
pub fn beside_the_base(finding: &Finding) -> Option<&'static str> {
    finding.pre_existing.map(|there| if there { "already in the base" } else { "brought by this change" })
}
