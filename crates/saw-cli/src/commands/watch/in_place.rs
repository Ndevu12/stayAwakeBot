//! Puts `saw watch` in place, takes it back, and says where it stands, in the words main uses.

use std::path::Path;

use saw_domains::host::watch_alerts::{fields, what_happened};
use saw_domains::host::watch_on_this_machine::{open_in_record, settled, RECORD_UNREAD};
use saw_domains::host::watching::OpenMatter;
use saw_model::documents::watch_status::{Matter, Schedule, Since, WatchStatusDocument};
use saw_platform::programs::notifications::{Delivery, Notifier};
use saw_platform::watch::acknowledgement::load_acknowledgement;
use saw_platform::watch::record::{read_record, RecordRead};
use saw_platform::watch::schedule::{placed_since, starts_this_saw, supported, Placing, ScheduleState, Settled, TakenBack};

const CLEAN: u8 = 0;
const FINDINGS: u8 = 1;
const INCOMPLETE: u8 = 2;
const SCHEMA_VERSION: u32 = 1;
const NOTIFICATION_TITLE: &str = "saw";
const DEAL_WITH_IT: &str = "Run `saw harden`, then `saw audit` to find what brings it back.";

/// Where the watcher keeps its record and `saw harden`'s acknowledgement, and the time now.
pub struct WatchFiles<'a> {
    pub record: &'a Path,
    pub acknowledgement: &'a Path,
    pub now: f64,
}

/// Put `saw watch` in place and show where it will tell the operator. Gives the status and lines.
pub fn put_in_place(placing: &Placing<'_>, home: &Path, notifier: &dyn Notifier) -> (u8, Vec<String>) {
    let line = match placing.settle(home) {
        Settled::Problem => return (INCOMPLETE, vec!["`saw watch` could not be put in place.".into()]),
        Settled::Replaced { .. } => "`saw watch` had been changed on this machine. It has been put back.",
        Settled::StartsThisSaw { .. } => "`saw watch` started an older saw. It now starts this one.",
        Settled::InPlace => "`saw watch` was already in place.",
        Settled::Placed { active: true } => "`saw watch` is now in place: it ends code saw has identified, from now on and after every login.",
        Settled::Placed { active: false } => "`saw watch` will be in place from your next login.",
    };
    let mut lines = vec![line.to_string()];
    match notifier.send(NOTIFICATION_TITLE, "saw will tell you here when it stops code running on this machine, and once a day.", false) {
        Delivery::Sent => {}
        Delivery::Unconfirmed => lines.push("A notification was sent to show where saw will tell you. If none appeared, allow notifications for Script Editor in System Settings.".into()),
        Delivery::Failed | Delivery::Unavailable => lines.push("Notifications could not be shown on this machine. Run `saw watch status` to see what it finds.".into()),
    }
    (CLEAN, lines)
}

/// Take `saw watch` back, leaving anything else under its name. Gives the status and the line.
pub fn take_back(placing: &Placing<'_>) -> (u8, String) {
    match placing.take_back() {
        TakenBack::Removed => (CLEAN, "`saw watch` has been taken back.".into()),
        TakenBack::NothingToRemove => (CLEAN, "`saw watch` was not in place.".into()),
        TakenBack::LeftAlone(_) => (INCOMPLETE, "Something else is there under that name. It has been left alone.".into()),
    }
}

/// Say where the watcher stands, as lines. Gives the status and the text.
pub fn status_text(placing: &Placing<'_>, files: &WatchFiles<'_>) -> (u8, String) {
    let (status, document) = status_document(placing, files);
    let stalled = document.matters.iter().any(|matter| matter.kind == "not-checking");
    let mut lines = vec![if stalled { STALLED.to_string() } else { schedule_line(document.schedule).to_string() }];
    lines.extend(document.matters.iter().filter(|matter| matter.kind != "not-checking").map(|matter| matter.line.clone()));
    if let Some(since) = &document.since {
        lines.push(std::iter::once(since.heading.clone()).chain(since.lines.iter().cloned()).collect::<Vec<_>>().join(" "));
    }
    (status, lines.join("\n"))
}

const STALLED: &str = "`saw watch` is in place but has not run recently. Run `saw watch stop`, then `saw watch`.";

fn schedule_line(schedule: Schedule) -> &'static str {
    match schedule {
        Schedule::InPlace => "`saw watch` is in place.",
        Schedule::FromNextLogin => "`saw watch` will be in place from your next login. Run `saw watch` to start it now.",
        Schedule::StartsAnOlderSaw => "`saw watch` still starts an older saw. Run `saw watch` to start this one.",
        Schedule::NotInPlace => "`saw watch` is not in place. Run `saw watch`.",
        Schedule::Changed => "`saw watch` had been changed on this machine. Run `saw watch` to put it back.",
        Schedule::CouldNotTell => "Whether `saw watch` is in place could not be established.",
    }
}

/// Give an open matter its kind, the line that says it, and whether every command says it.
pub fn matter_of(open: OpenMatter) -> Matter {
    let (kind, line, urgent) = match open {
        OpenMatter::CameBack => ("came-back", format!("Code stopped here before came back and has not been dealt with. {DEAL_WITH_IT}"), true),
        OpenMatter::NotStopped => ("not-stopped", "Code was running here that could not be stopped. Run `saw harden`.".to_string(), true),
        OpenMatter::NotChecking => ("not-checking", "`saw watch` has not run recently. Run `saw watch status`.".to_string(), true),
        OpenMatter::NotShown => ("not-shown", "Notifications could not be shown on this machine; saw tells you here instead.".to_string(), false),
        OpenMatter::RecordUnread => ("record-unread", format!("{RECORD_UNREAD} Run `saw watch stop`, then `saw watch`."), true),
    };
    Matter { kind: kind.into(), line, urgent }
}

/// Build the `watch-status` document of the schedule, every matter still open, and what happened
/// since the last report. Gives the status with it.
pub fn status_document(placing: &Placing<'_>, files: &WatchFiles<'_>) -> (u8, WatchStatusDocument) {
    let (schedule, mut status) = if !supported() {
        (Schedule::CouldNotTell, INCOMPLETE)
    } else {
        match placing_state(placing) {
            ScheduleState::Absent => (Schedule::NotInPlace, FINDINGS),
            ScheduleState::Pristine if !starts_this_saw(placing.item, placing.own_program) => (Schedule::StartsAnOlderSaw, FINDINGS),
            ScheduleState::Pristine if is_held(placing) => (Schedule::InPlace, CLEAN),
            ScheduleState::Pristine => (Schedule::FromNextLogin, FINDINGS),
            _ => (Schedule::Changed, FINDINGS),
        }
    };
    let kept = match read_record(files.record) {
        RecordRead::Kept(kept) => settled(&kept, load_acknowledgement(files.acknowledgement).as_ref()),
        RecordRead::Unreadable => saw_utils::data_value::Value::map(Vec::new()),
    };
    let open = open_in_record(files.record, files.acknowledgement, files.now, status == CLEAN, placed_since(placing.install_record));
    let matters: Vec<Matter> = open.into_iter().map(matter_of).collect();
    if matters.iter().any(|matter| matter.urgent) {
        status = status.max(FINDINGS);
    }
    let said = what_happened(&kept.get("since").map(|since| fields(&since)).unwrap_or_default());
    let heading = if kept.get("daily_for").is_some_and(|day| day.is_truthy()) { "Since the last report:" } else { "Since saw started watching:" };
    let since = (!said.is_empty()).then(|| Since { heading: heading.into(), lines: said });
    (status, WatchStatusDocument { schema_version: SCHEMA_VERSION, schedule, matters, since })
}

fn placing_state(placing: &Placing<'_>) -> ScheduleState {
    saw_platform::watch::schedule::verdict(placing.item, placing.install_record, placing.own_program)
}

fn is_held(placing: &Placing<'_>) -> bool {
    saw_platform::watch::schedule::is_running(placing.manager, placing.runner)
}
