//! Answers one JSON request a line: runs `saw harden` or its take-back on the folders it names, the
//! other steps answered by the request, and prints the status, the report and the commands asked.

#[cfg(unix)]
mod probe {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::{self, BufRead, Write};
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use saw_act::PassStopped;
    use saw_cli::commands::harden::steps::{PutInPlaceSteps, TakeBackSteps, put_in_place, take_back};
    use saw_cli::commands::harden::this_machine::ThisMachine;
    use saw_cli::commands::harden::watch_schedule::{settle_watch, take_watch_back};
    use saw_platform::watch::schedule::{service_manager_runner, Placing};
    use saw_domains::host::models::HygieneIssue;
    use saw_domains::host::outcome::{CheckOutcome, CheckState};
    use saw_model::agent_approvals::{AgentsCorrected, AgentsTakenBack};
    use saw_model::editor_controls::{EditorsCorrected, EditorsTakenBack};
    use saw_model::harden::{Asking, HooksSettled, LiveCodeEnding, LiveCodeStop, WatchSettled, WatchTakenBack};
    use saw_model::host_denials::DenialOutcome;
    use saw_platform::env::Environment;
    use saw_platform::host_denial::HostRights;
    use saw_platform::programs::{Finished, RunInvocation};
    use saw_utils::local_time::Now;
    use serde_json::{Value as Json, json};

    /// The machine under test, with the steps not under test answered by the request.
    struct Answered<'a> {
        machine: ThisMachine<'a>,
        request: &'a Json,
    }

    impl Answered<'_> {
        /// Hand `act` `saw watch`'s item in the prepared home, placed for a fixed saw with no service
        /// manager, so nothing on this machine is asked.
        fn placing<T>(&self, act: impl FnOnce(&Placing<'_>) -> T) -> T {
            let (item, install_record) = (self.machine.stores.watch_schedule(), self.machine.stores.watch_install());
            let own_program = vec!["/opt/saw/bin/saw".to_string()];
            let runner = service_manager_runner();
            act(&Placing { item: &item, install_record: &install_record, own_program: &own_program, manager: None, runner: &runner })
        }
    }

    fn path(value: &Json) -> PathBuf {
        let hex = value.as_str().unwrap_or_default();
        PathBuf::from(std::ffi::OsString::from_vec((0..hex.len()).step_by(2).filter_map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()))
    }

    fn flag(value: &Json, key: &str) -> bool {
        value[key].as_bool().unwrap_or_default()
    }

    impl Answered<'_> {
        fn folders(&self) -> Vec<PathBuf> {
            self.request["folders"].as_array().into_iter().flatten().map(path).collect()
        }
    }

    impl PutInPlaceSteps for Answered<'_> {
        fn supported(&self) -> bool {
            true
        }
        fn examine_live_code(&self) -> CheckOutcome {
            let examined = &self.request["examined"];
            let issues: Vec<HygieneIssue> = examined["issues"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|issue| HygieneIssue::new(issue[0].as_str().unwrap_or_default(), issue[1].as_str().unwrap_or_default(), "t", "d", "r"))
                .collect();
            let state = match examined["state"].as_str() {
                Some("blocked") => CheckState::Blocked,
                _ if issues.iter().any(|issue| issue.severity == "unknown") => CheckState::Unknown,
                _ if issues.is_empty() => CheckState::CheckedClean,
                _ => CheckState::Found,
            };
            CheckOutcome { label: "running processes".into(), state, issues, reason: examined["reason"].as_str().map(String::from) }
        }
        fn stop_live_code(&self) -> LiveCodeStop {
            let stop = &self.request["stop"];
            if stop.is_string() {
                return LiveCodeStop::Failed(stop.as_str().unwrap_or_default().into());
            }
            LiveCodeStop::Ended(LiveCodeEnding {
                finished: flag(stop, "finished"),
                matched: flag(stop, "matched"),
                survived: flag(stop, "survived"),
                frozen_left: flag(stop, "frozen_left"),
                refused: flag(stop, "refused"),
                cannot_reach_the_machines_root: flag(stop, "cannot_reach_the_machines_root"),
                asking: match stop["asking"].as_str() {
                    Some("not-an-administrator") => Asking::NotAnAdministrator,
                    Some("not-available") => Asking::NotAvailable,
                    _ => Asking::Other,
                },
                left_unidentified: flag(stop, "left_unidentified"),
                quiet: flag(stop, "quiet"),
            })
        }
        fn folders(&self) -> Vec<PathBuf> {
            Answered::folders(self)
        }
        fn apply(&self, folder: &Path) -> Result<DenialOutcome, PassStopped> {
            PutInPlaceSteps::apply(&self.machine, folder)
        }
        fn settle_hooks(&self) -> Option<HooksSettled> {
            let hooks = self.request["hooks"].as_object()?;
            let hooks = Json::Object(hooks.clone());
            Some(HooksSettled { settled: flag(&hooks, "settled"), changed: flag(&hooks, "changed"), repaired: flag(&hooks, "repaired"), may_not_run: hooks["may_not_run"].as_str().map(String::from) })
        }
        fn settle_watch(&self) -> Option<WatchSettled> {
            if self.request["watch"] == "item" {
                return Some(self.placing(|placing| settle_watch(placing, &self.machine.environment.home())));
            }
            let watch = Json::Object(self.request["watch"].as_object()?.clone());
            Some(WatchSettled { settled: flag(&watch, "settled"), replaced: flag(&watch, "replaced"), changed: flag(&watch, "changed"), problem: flag(&watch, "problem") })
        }
        fn watch_supported(&self) -> bool {
            flag(self.request, "watch_supported")
        }
        fn settle_editors(&self) -> Option<EditorsCorrected> {
            self.machine.settle_editors()
        }
        fn settle_agents(&self) -> Option<AgentsCorrected> {
            self.machine.settle_agents()
        }
        fn hooks_altered(&self) -> bool {
            flag(self.request, "altered")
        }
        fn hooks_run_saw(&self) -> bool {
            flag(self.request, "saw_runs")
        }
        fn sudo_saw(&self) -> String {
            "sudo saw".into()
        }
    }

    impl TakeBackSteps for Answered<'_> {
        fn supported(&self) -> bool {
            true
        }
        fn take_watch_back(&self) -> Option<WatchTakenBack> {
            if self.request["unschedule"] == "item" {
                return Some(self.placing(take_watch_back));
            }
            match self.request["unschedule"].as_str()? {
                "removed" => Some(WatchTakenBack::Removed),
                "nothing" => Some(WatchTakenBack::NothingToRemove),
                _ => Some(WatchTakenBack::Left),
            }
        }
        fn take_editors_back(&self) -> Option<EditorsTakenBack> {
            self.machine.take_editors_back()
        }
        fn take_agents_back(&self) -> Option<AgentsTakenBack> {
            self.machine.take_agents_back()
        }
        fn folders(&self) -> Vec<PathBuf> {
            Answered::folders(self)
        }
        fn remove(&self, folder: &Path) -> DenialOutcome {
            self.machine.remove(folder)
        }
        fn sudo_saw(&self) -> String {
            "sudo saw".into()
        }
    }

    /// Read what the watcher counted, let the record change as a run would, then acknowledge it.
    fn acknowledge(request: &Json) -> Json {
        use saw_cli::commands::harden::watcher_acknowledgement::{acknowledge_the_watcher, watcher_counted};
        let shared = PathBuf::from(request["shared"].as_str().unwrap_or_default());
        let counted = watcher_counted(&shared);
        if let Some(during) = request["during"].as_str() {
            std::fs::write(shared.join("watch-events.json"), during).expect("the record is rewritten");
        }
        json!({"line": acknowledge_the_watcher(counted.as_ref(), &shared)})
    }

    fn answer(request: &Json) -> Json {
        if request["ask"] == "acknowledge" {
            return acknowledge(request);
        }
        let variables: BTreeMap<String, String> =
            request["env"].as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect();
        let environment = Environment::from_variables(variables);
        let now = Now { utc_microseconds: i128::from(request["now"].as_i64().unwrap_or_default()), local_offset_seconds: 0 };
        let answers: RefCell<Vec<Json>> = RefCell::new(request["answers"].as_array().cloned().unwrap_or_default().into_iter().rev().collect());
        let asked = RefCell::new(Vec::new());
        let scripted: &RunInvocation<'_> = &|invocation| {
            let command: Vec<String> = std::iter::once(invocation.program.as_os_str()).chain(invocation.arguments()).map(|part| part.to_string_lossy().into_owned()).collect();
            asked.borrow_mut().push(command);
            let answer = answers.borrow_mut().pop().unwrap_or(Json::Null);
            Ok(Finished { code: answer[0].as_i64().map(|code| code as i32), stdout: answer[1].as_str().unwrap_or_default().as_bytes().to_vec(), stderr: Vec::new() })
        };
        let rights = match request["privileged"].as_bool() {
            Some(privileged) => HostRights { privileged, environment: &environment, run: scripted },
            None => HostRights::of_this_process(&environment),
        };
        let answered = Answered { machine: ThisMachine::new(&environment, &rights, &now), request };
        let done = if request["ask"] == "take_back" { Ok(take_back(&answered)) } else { put_in_place(&answered) };
        match done {
            Ok((status, text)) => json!({"status": status, "text": text, "asked": asked.into_inner()}),
            Err(stopped) => json!({"stopped": stopped.0}),
        }
    }

    pub fn main() {
        let mut out = io::stdout().lock();
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
            let _ = writeln!(out, "{}", answer(&request));
        }
    }
}

fn main() {
    #[cfg(unix)]
    probe::main();
}
