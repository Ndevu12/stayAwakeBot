//! Lists the payloads a fix leaves on the base, where only the checkout's links lead to them.

use std::fs;
use std::io::ErrorKind;

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::checkout_files::{REGULAR_FILE, place_in};
use super::fix_checkout::FixCheckout;
use crate::remediation::Manual;
use crate::remediation::linked_folders::{ByEveryName, LinkedFolders};
use crate::remediation::oracle::{ContentJudge, READ_ERROR};

/// Marks an entry whose file a tool opens only through a link in the checkout.
const BEHIND_A_LINK: &str = "behind-a-link";

/// Give a review entry for each file the fix leaves stored that is a payload under a name only the checkout's links give it.
pub(super) fn still_stored(copy: &FixCheckout<'_>, base: &str, only_in_checkout: &LinkedFolders, judge: &dyn ContentJudge) -> Vec<Manual> {
    let judge = ByEveryName { judge, linked: only_in_checkout };
    let is_a_file = |path: &&SurrogateText| copy.stored().get(path).is_some_and(|listed| listed.iter().any(|(mode, _)| mode.starts_with(REGULAR_FILE)));
    only_in_checkout.files().filter(is_a_file).filter_map(|path| {
        let signature_id = match fs::read(place_in(&copy.folders().holding(path).dir, path)?) {
            Ok(content) => judge.confirms(&content, &path.with_surrogates_replaced(), false).filter(|said| !said.is_empty())?,
            Err(error) if error.kind() == ErrorKind::NotFound => return None,
            Err(_) => READ_ERROR.to_string(),
        };
        let opened_as = only_in_checkout.opened_as(path)?;
        let action = format!("'{base}' still stores this file. Read it, and remove it from '{base}' when nothing there needs it. It is {opened_as}, through a link in your checkout.");
        Some(Manual { path: path.clone(), signature_id, reason: BEHIND_A_LINK.to_string(), action: SurrogateText::from(action), line: None })
    }).collect()
}

/// Tell whether a tool opens an entry's file only through a link in the checkout.
pub(super) fn only_the_checkout_opens(entry: &Manual) -> bool {
    entry.reason == BEHIND_A_LINK
}
