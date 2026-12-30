//! Says whether a finding was in the base of `saw scan --base` or the change brings it.

use saw_model::documents::scan::Finding;

/// Say where a finding stands beside the base, None for a run that compared with none.
pub fn beside_the_base(finding: &Finding) -> Option<&'static str> {
    finding.pre_existing.map(|there| match (there, finding.outside_checked_out_history) {
        (true, _) => "already in the base",
        (false, true) => "in history this checkout does not hold",
        (false, false) => "brought by this change",
    })
}
