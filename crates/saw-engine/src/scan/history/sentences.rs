//! Writes the sentence a read of a repository's stored history comes to, as main writes it.

use std::collections::BTreeMap;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::ROUNDS;

const ASK_TO_CLONE: &str = " Clone this repository again, or re-run with `--external`, to read the rest.";
const SHOWN_PATH_LIMIT: usize = 200;

/// What a read of a repository's stored history came to: its sentence, and whether it found a
/// confirmed payload there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryReading {
    pub text: String,
    pub found_payload: bool,
}

/// What the rounds of a history read covered.
#[derive(Debug, Default)]
pub(super) struct Covered {
    pub(super) scanned: i64,
    pub(super) paths: usize,
    pub(super) beyond: usize,
    pub(super) past: usize,
    pub(super) enumerated: bool,
    pub(super) ask_to_clone: bool,
    pub(super) unread: usize,
    pub(super) elsewhere: usize,
}

/// Say what a history read that returned no stored version came to. Takes whether everything it
/// stores was enumerated and whether to ask for a fresh clone. Returns the reading.
pub(super) fn nothing_stored(enumerated: bool, ask_to_clone: bool) -> HistoryReading {
    let text = if enumerated {
        "History was read: this repository stores no earlier version of any path.".to_string()
    } else {
        format!(
            "History could not be read: nothing was returned for this repository, so whether it still stores a payload is \
             UNKNOWN, not no.{}",
            if ask_to_clone { ASK_TO_CLONE } else { "" }
        )
    };
    HistoryReading { text, found_payload: false }
}

/// Say that a history read stopped partway. Takes what stopped it. Returns the reading.
pub(super) fn stopped(by: &str) -> HistoryReading {
    let text = format!("History could not be read ({by}), so whether this repository still stores a payload is UNKNOWN, not no.");
    HistoryReading { text, found_payload: false }
}

/// Say what the rounds of a history read came to. Takes what they covered, the confirmed findings
/// and the paths history stores a link at. Returns the reading.
pub(super) fn of_rounds(covered: &Covered, hits: &[Finding], links: &BTreeMap<String, Vec<String>>) -> HistoryReading {
    let mut scanned = covered.scanned;
    let mut cut = String::new();
    if !covered.enumerated {
        cut.push_str(" Not all of what it stores could be enumerated.");
    }
    if covered.beyond > 0 {
        cut.push_str(&format!(
            " {} earlier version(s) of {} path(s) are past the {ROUNDS} versions of each path it reads, so whether they hold a \
             payload is UNKNOWN, not no.",
            covered.beyond, covered.past
        ));
    }
    if covered.ask_to_clone {
        cut.push_str(ASK_TO_CLONE);
    }
    if covered.unread > 0 {
        scanned -= covered.unread as i64;
        cut.push_str(&format!(" {} stored version(s) could not be read at all.", covered.unread));
    }
    if covered.elsewhere > 0 {
        scanned -= covered.elsewhere as i64;
        cut.push_str(&format!(
            " {} stored version(s) are in Git LFS and were not checked. Run `git lfs fetch --all`, then scan again.",
            covered.elsewhere
        ));
    }
    if !hits.is_empty() {
        return HistoryReading { text: payloads_stored(hits, links, &cut), found_payload: true };
    }
    let paths = covered.paths;
    let text = if covered.enumerated && covered.unread == 0 && covered.elsewhere == 0 && covered.beyond == 0 {
        format!("History was read: no confirmed payload in {scanned} stored version(s) across {paths} path(s).{cut}")
    } else {
        format!(
            "History was read in part: no confirmed payload in {scanned} stored version(s) across {paths} path(s), so whether it \
             still stores one is UNKNOWN, not no.{cut}"
        )
    };
    HistoryReading { text, found_payload: false }
}

/// Name the files history still stores with a payload: up to three payloads and two links first,
/// five in all. Takes the confirmed findings, the stored links and what the read did not cover.
fn payloads_stored(hits: &[Finding], links: &BTreeMap<String, Vec<String>>, cut: &str) -> String {
    let paths: BTreeMap<Vec<u32>, &SurrogateText> = hits.iter().map(|hit| (hit.path.code_points(), &hit.path)).collect();
    let is_link = |path: &&SurrogateText| links.contains_key(&path.with_surrogates_replaced());
    let payloads: Vec<&SurrogateText> = paths.values().copied().filter(|path| !is_link(path)).collect();
    let redirects: Vec<&SurrogateText> = paths.values().copied().filter(is_link).collect();
    let mut named: Vec<&SurrogateText> = payloads.iter().take(3).chain(redirects.iter().take(2)).copied().collect();
    let room = 5usize.saturating_sub(named.len());
    named.extend(payloads.iter().skip(3).chain(redirects.iter().skip(2)).take(room).copied());
    let shown: Vec<String> = named.iter().map(|path| plain(path, SHOWN_PATH_LIMIT)).collect();
    let more = paths.len() - named.len();
    let and_more = if more > 0 { format!("; and {more} more") } else { String::new() };
    format!(
        "{} file(s) are still stored with the payload in this repository's history: {}{and_more}. Run `saw fix amend` to take \
         them out.{cut}",
        paths.len(),
        shown.join("; ")
    )
}
