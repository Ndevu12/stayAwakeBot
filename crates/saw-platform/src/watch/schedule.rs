//! Reads the item that keeps `saw watch` running: whether saw recorded placing it, when, with what
//! command, and whether the item is still exactly what saw wrote.

use std::path::Path;
use std::time::Duration;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

use crate::files::{read_regular, Follow};
use crate::programs::{Runner, SystemRunner};
use crate::sandbox::write::{self, AtALink, Mode};
use crate::services::{Job, Manager, Platform};

/// The names the watcher's job has under each service manager.
pub const WATCH_JOB: Job<'static> = Job { label: "com.ndevu.saw.watch", unit: "saw-watch.service", task: "saw-watch" };
/// How long the service manager has to answer.
pub const MANAGER_TIME_LIMIT: Duration = Duration::from_secs(20);

/// Run the service manager's commands on this machine, each within its time limit.
pub fn service_manager_runner() -> SystemRunner {
    SystemRunner { timeout: MANAGER_TIME_LIMIT }
}
const MOST_ITEM_BYTES: u64 = 256 << 10;
const WINDOWS_FOLDER: &str = r"C:\Windows";

/// What the scheduled item that runs `saw watch` is to saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleState {
    Pristine,
    Altered,
    Absent,
    Unreadable,
}

impl ScheduleState {
    /// Name the state as main names it. Returns the name.
    pub fn as_str(self) -> &'static str {
        match self {
            ScheduleState::Pristine => "pristine",
            ScheduleState::Altered => "altered",
            ScheduleState::Absent => "absent",
            ScheduleState::Unreadable => "unreadable",
        }
    }
}

/// Tell whether this system can keep the watcher running. Returns the answer.
pub fn supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "linux", windows))
}

/// Tell whether saw recorded placing the item. Takes the install record's path. Returns whether
/// anything is at that path, readable or not.
pub fn was_placed(install_record: &Path) -> bool {
    std::fs::symlink_metadata(install_record).is_ok()
}

/// Tell when saw last placed the item. Takes the install record's path. Returns its modification
/// time in seconds as main's `st_mtime` gives it, or none for a missing record, a link or anything
/// that is not a file.
pub fn placed_since(install_record: &Path) -> Option<f64> {
    let info = std::fs::symlink_metadata(install_record).ok().filter(std::fs::Metadata::is_file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(info.mtime() as f64 + info.mtime_nsec() as f64 * 1e-9)
    }
    #[cfg(not(unix))]
    {
        let since = info.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(since.as_secs() as f64 + f64::from(since.subsec_nanos()) * 1e-9)
    }
}

/// Read the command saw last placed the item with. Takes the install record's path. Returns its
/// words, or none for a missing or malformed record.
pub fn recorded(install_record: &Path) -> Option<Vec<SurrogateText>> {
    let raw = read_regular(install_record, MOST_ITEM_BYTES, Follow::NoLinks, None).ok()?;
    let data = loads(std::str::from_utf8(&raw).ok()?).ok()?;
    let argv = data.as_map().and_then(|_| data.get("argv"))?;
    let words: Vec<SurrogateText> = argv.as_list()?.iter().map(|word| word.to_surrogate_text()).collect::<Option<_>>()?;
    (!words.is_empty()).then_some(words)
}

/// Write the item saw places for a command on a system. Takes the system's service manager and the
/// command's words. Returns the item's text.
pub fn item_text(platform: Platform, argv: &[String]) -> String {
    match platform {
        Platform::Systemd => systemd_unit(argv),
        Platform::WindowsScheduler => scheduled_task(argv),
        Platform::Launchd => launch_agent(argv),
    }
}

fn systemd_unit(argv: &[String]) -> String {
    format!(
        "[Unit]\nDescription=saw — keep checking this machine for code running with no file behind it\n\n[Service]\nType=simple\nWorkingDirectory=/\nExecStart={} watch run\nRestart=always\nRestartSec=10\nNice=10\nIOSchedulingClass=idle\n\n[Install]\nWantedBy=default.target\n",
        argv.join(" ")
    )
}

/// Quote one task argument the way the task scheduler reads it. Takes the argument. Returns it.
fn task_quoted(word: &str) -> String {
    if !word.is_empty() && !word.contains([' ', '\t', '"']) {
        return word.to_string();
    }
    format!("\"{}\"", word.replace('"', "\\\""))
}

/// Escape the three characters main's `xml.sax.saxutils.escape` escapes. Takes the text. Returns it.
fn xml_escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn scheduled_task(argv: &[String]) -> String {
    let command = xml_escaped(argv.first().map_or("", String::as_str));
    let words: Vec<String> = argv.iter().skip(1).map(String::as_str).chain(["watch", "run"]).map(task_quoted).collect();
    let arguments = xml_escaped(&words.join(" "));
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n<Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\n<Settings>\n<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n<RestartOnFailure><Interval>PT10S</Interval><Count>999</Count></RestartOnFailure>\n<StartWhenAvailable>true</StartWhenAvailable>\n</Settings>\n<Actions><Exec>\n<Command>{command}</Command>\n<Arguments>{arguments}</Arguments>\n<WorkingDirectory>{WINDOWS_FOLDER}</WorkingDirectory>\n</Exec></Actions>\n</Task>\n"
    )
}

fn launch_agent(argv: &[String]) -> String {
    let label = WATCH_JOB.label;
    let strings: String = argv.iter().map(String::as_str).chain(["watch", "run"]).map(|word| format!("\t\t<string>{word}</string>\n")).collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>{label}</string>\n\t<key>ProgramArguments</key>\n\t<array>\n{strings}\t</array>\n\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ProcessType</key>\n\t<string>Background</string>\n\t<key>LowPriorityIO</key>\n\t<true/>\n</dict>\n</plist>\n"
    )
}

/// Judge what the item is to saw: exactly what saw wrote for the recorded command or for saw's own
/// command, something else, missing, or unreadable. Takes the item's path, the install record's
/// path and saw's own command. Returns the state: a link is never pristine.
pub fn verdict(item: &Path, install_record: &Path, own_program: &[String]) -> ScheduleState {
    let from_record = recorded(install_record).and_then(|words| words.iter().map(|word| word.as_str().map(str::to_string)).collect::<Option<Vec<_>>>());
    judged(item, &[from_record, Some(own_program.to_vec())])
}

/// Tell whether the item is exactly what saw writes for its own command, the saw running now.
pub fn starts_this_saw(item: &Path, own_program: &[String]) -> bool {
    judged(item, &[Some(own_program.to_vec())]) == ScheduleState::Pristine
}

/// Judge an item against the commands saw may have written it for.
fn judged(item: &Path, commands: &[Option<Vec<String>>]) -> ScheduleState {
    match std::fs::symlink_metadata(item) {
        Ok(info) if info.file_type().is_symlink() => return ScheduleState::Altered,
        Ok(_) => {}
        Err(_) => return ScheduleState::Absent,
    }
    let raw = match read_regular(item, MOST_ITEM_BYTES, Follow::NoLinks, None) {
        Ok(raw) => raw,
        Err(_) if larger_than_the_most(item) => return ScheduleState::Altered,
        Err(_) => return ScheduleState::Unreadable,
    };
    let Ok(text) = String::from_utf8(raw) else { return ScheduleState::Altered };
    let platform = Platform::current();
    if commands.iter().flatten().any(|argv| !argv.is_empty() && text == item_text(platform, argv)) {
        return ScheduleState::Pristine;
    }
    ScheduleState::Altered
}

/// Tell whether a path is a regular file larger than an item saw reads. Takes the path. Returns the
/// answer, false when it cannot be told.
fn larger_than_the_most(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|info| info.is_file() && info.len() > MOST_ITEM_BYTES)
}

/// Tell whether the service manager holds the watcher's job now. Takes the service manager, none
/// on a machine without one, and the runner. Returns the answer.
pub fn is_running(manager: Option<&Manager>, runner: &dyn Runner) -> bool {
    manager.is_some_and(|manager| manager.is_running(WATCH_JOB, runner))
}

/// Where `saw watch`'s item lives and what places it: the item, the record of placing it, saw's
/// own command, the service manager, none on a machine without one, and the runner.
pub struct Placing<'a> {
    pub item: &'a Path,
    pub install_record: &'a Path,
    pub own_program: &'a [String],
    pub manager: Option<&'a Manager>,
    pub runner: &'a dyn Runner,
}

/// What putting the item in place did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settled {
    Placed { active: bool },
    InPlace,
    Replaced { active: bool },
    StartsThisSaw { active: bool },
    Problem,
}

/// What taking the item back did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TakenBack {
    Removed,
    NothingToRemove,
    LeftAlone(ScheduleState),
}

/// Folders the system empties on a restart: a program there is gone after one.
const EMPTIED_ON_RESTART: [&str; 4] = ["/tmp/", "/private/tmp/", "/var/tmp/", "/dev/shm/"];

/// Tell whether the program a command names is still there after a restart.
pub fn survives_a_restart(argv: &[String], home: &Path) -> bool {
    let first = argv.first().map_or("", String::as_str);
    let named = match first.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("{}{rest}", home.display()),
        _ => first.to_string(),
    };
    !EMPTIED_ON_RESTART.iter().any(|folder| named.starts_with(folder))
}

impl Placing<'_> {
    fn activate(&self) -> bool {
        self.manager.is_some_and(|manager| manager.activate(WATCH_JOB, self.item, self.runner))
    }

    fn running(&self) -> bool {
        is_running(self.manager, self.runner)
    }

    fn state(&self) -> ScheduleState {
        verdict(self.item, self.install_record, self.own_program)
    }

    /// Put the item in place, or put back one that was changed or stopped.
    pub fn settle(&self, home: &Path) -> Settled {
        if !supported() || !survives_a_restart(self.own_program, home) {
            return Settled::Problem;
        }
        let was = self.state();
        let started_an_older_saw = was == ScheduleState::Pristine && !starts_this_saw(self.item, self.own_program);
        if was == ScheduleState::Pristine && !started_an_older_saw {
            if self.running() {
                return Settled::InPlace;
            }
            return Settled::Replaced { active: self.activate() };
        }
        if was == ScheduleState::Unreadable {
            return Settled::Problem;
        }
        let text = item_text(Platform::current(), self.own_program);
        if write::replace(self.item, text.as_bytes(), Mode::Set(0o644), AtALink::Replace).is_err() {
            return Settled::Problem;
        }
        let words = Value::list(self.own_program.iter().map(|word| Value::Text(word.clone())).collect());
        let record = Value::map(vec![(Value::Text("version".into()), Value::Integer(1)), (Value::Text("argv".into()), words)]);
        if let Some(text) = dumps(&record) {
            let _ = write::replace(self.install_record, text.as_bytes(), Mode::AsAPlainWrite, AtALink::FollowTrusted);
        }
        let active = self.activate();
        match was {
            ScheduleState::Absent => Settled::Placed { active },
            _ if started_an_older_saw => Settled::StartsThisSaw { active },
            _ => Settled::Replaced { active },
        }
    }

    /// Take back the item saw placed, and nothing else.
    pub fn take_back(&self) -> TakenBack {
        match self.state() {
            ScheduleState::Absent => return TakenBack::NothingToRemove,
            ScheduleState::Pristine => {}
            other => return TakenBack::LeftAlone(other),
        }
        if let Some(manager) = self.manager {
            manager.deactivate(WATCH_JOB, self.item, self.runner);
        }
        if write::remove_file(self.item).is_err() {
            return TakenBack::LeftAlone(ScheduleState::Unreadable);
        }
        if self.state() != ScheduleState::Absent {
            return TakenBack::LeftAlone(ScheduleState::Altered);
        }
        let _ = write::remove_file(self.install_record);
        TakenBack::Removed
    }
}
