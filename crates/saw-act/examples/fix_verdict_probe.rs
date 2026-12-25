//! Answers one JSON request a line: grades and renders a fix verdict, grades a checkout pass, or reads what
//! the history still stores and settles the arrivals, and prints what each came to.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use saw_act::fix::{
    ArrivalAnswers, Arrivals, BaseFix, BaseState, Checkout, CheckoutDetail, FixVerdict, History, HistoryHold, HoldPlace, Remedy, checkout_clauses,
    checkout_of, confirmed_versions, delivered_holds, history_holds, remediation_record, render_fix_verdict, settled_arrivals, versions_held,
};
use saw_act::remediation::live::{CheckoutResult, LiveResult, StoredContent};
use saw_act::remediation::oracle::{ContentJudge, SCAN_ERROR};
use saw_act::remediation::preserve::Preserved;
use saw_git::history::GitRepo;
use saw_git::{Folders, Git};
use saw_model::scan_report::dependency_actions::DependencyAction;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value as Json, json};

const PAYLOAD_MARK: &[u8] = concat!("global[", "'!'", "]='").as_bytes();

/// Confirms content carrying the payload sample and fails to judge content marked BROKEN.
struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        let holds = |mark: &[u8]| content.windows(mark.len()).any(|window| window == mark);
        if holds(b"BROKEN") {
            return Some(SCAN_ERROR.to_string());
        }
        holds(PAYLOAD_MARK).then(|| "payload".to_string())
    }
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().map(text).collect()
}

fn paths(value: &Json) -> Vec<SurrogateText> {
    texts(value).iter().map(|path| SurrogateText::from(path.as_str())).collect()
}

fn count(value: &Json) -> usize {
    value.as_u64().unwrap_or_default() as usize
}

fn shown(paths: &[SurrogateText]) -> Json {
    json!(paths.iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>())
}

fn state(name: &str) -> BaseState {
    let states = [BaseState::NothingToFix, BaseState::SuspiciousOnly, BaseState::Prepared, BaseState::PrOpened, BaseState::Partial, BaseState::Manual, BaseState::Aborted, BaseState::PrFailed];
    states.into_iter().find(|state| state.as_str() == name).expect("a base state")
}

fn checkout(name: &str) -> Checkout {
    match name {
        "clean" => Checkout::Clean,
        "cleaned" => Checkout::Cleaned,
        "not-clean" => Checkout::NotClean,
        _ => Checkout::Unread,
    }
}

fn checkout_name(state: Checkout) -> &'static str {
    match state {
        Checkout::Clean => "clean",
        Checkout::Cleaned => "cleaned",
        Checkout::NotClean => "not-clean",
        Checkout::Unread => "unread",
    }
}

fn remedy_name(remedy: Remedy) -> &'static str {
    match remedy {
        Remedy::FixPr => "fix-pr",
        Remedy::Amend => "amend",
        Remedy::NamedOnly => "named-only",
    }
}

fn hold(value: &Json) -> HistoryHold {
    let place = match value["where"].as_str() {
        Some("head") => HoldPlace::Head,
        Some("branch") => HoldPlace::Branch,
        _ => HoldPlace::Stash,
    };
    let remedy = [Remedy::FixPr, Remedy::Amend, Remedy::NamedOnly].into_iter().find(|remedy| remedy_name(*remedy) == value["remedy"]).expect("a remedy");
    HistoryHold { place, name: text(&value["name"]), paths: paths(&value["paths"]), remedy, on_remote: value["on_remote"].as_bool().unwrap_or(false) }
}

fn holds(value: &Json) -> Vec<HistoryHold> {
    value.as_array().into_iter().flatten().map(hold).collect()
}

fn hold_json(hold: &HistoryHold) -> Json {
    json!({"where": hold.place.as_str(), "name": hold.name, "paths": shown(&hold.paths), "remedy": remedy_name(hold.remedy), "on_remote": hold.on_remote})
}

fn history_json(history: &History) -> Json {
    json!({"holds": history.holds.iter().map(hold_json).collect::<Vec<_>>(), "unread": history.unread, "merges_left_unchecked": history.merges_left_unchecked})
}

fn taken(value: &Json) -> Vec<(SurrogateText, String, Vec<String>)> {
    value.as_array().into_iter().flatten().map(|item| (SurrogateText::from(text(&item[0]).as_str()), text(&item[1]), texts(&item[2]))).collect()
}

fn arrivals_json(found: &Arrivals) -> Json {
    json!({"files": shown(&found.files), "first_commits": found.first_commits, "unread": found.unread, "unread_records": found.unread_records,
           "take_out": found.take_out.iter().map(|(path, blob, forms)| json!([path.with_surrogates_replaced(), blob, forms])).collect::<Vec<_>>(),
           "taken_out_held": found.taken_out_held.iter().map(hold_json).collect::<Vec<_>>(), "not_saved": found.not_saved})
}

fn verdict(value: &Json) -> FixVerdict {
    let fix = &value["base_fix"];
    let mut base_fix = BaseFix::new(state(&text(&fix["state"])), &text(&fix["summary"]));
    base_fix.base = text(&fix["base"]);
    base_fix.branch = text(&fix["branch"]);
    base_fix.pull_request = fix["pull_request"].as_i64();
    base_fix.published = fix["published"].as_bool().unwrap_or(false);
    base_fix.remediation = text(&fix["remediation"]);
    base_fix.cause = text(&fix["cause"]);
    base_fix.pull_request_url = text(&fix["pull_request_url"]);
    base_fix.blocked_by = texts(&fix["blocked_by"]);
    let mut verdict = FixVerdict::new(&text(&value["repository"]), base_fix, checkout(&text(&value["checkout"])));
    let history = &value["history"];
    verdict.history = History { holds: holds(&history["holds"]), unread: text(&history["unread"]), merges_left_unchecked: text(&history["merges_left_unchecked"]) };
    let detail = &value["checkout_detail"];
    verdict.checkout_detail = CheckoutDetail {
        removed: count(&detail["removed"]),
        stripped: count(&detail["stripped"]),
        still_in: paths(&detail["still_in"]),
        unread: paths(&detail["unread"]),
        reasons: texts(&detail["reasons"]),
        notes: texts(&detail["notes"]),
        ..CheckoutDetail::default()
    };
    let found = &value["arrivals"];
    verdict.arrivals = Arrivals {
        files: paths(&found["files"]),
        first_commits: texts(&found["first_commits"]),
        unread: texts(&found["unread"]),
        unread_records: texts(&found["unread_records"]),
        take_out: taken(&found["take_out"]),
        taken_out_held: holds(&found["taken_out_held"]),
        not_saved: found["not_saved"].as_bool().unwrap_or(false),
    };
    verdict.kept_packages = value["kept_packages"].as_array().into_iter().flatten()
        .map(|package| DependencyAction { package: text(&package["package"]), command: package["command"].as_str().map(str::to_string) }).collect();
    verdict.removed = paths(&value["removed"]);
    let kept = &value["preserved"];
    verdict.preserved = preserved(kept);
    verdict.review = texts(&value["review"]);
    verdict
}

fn preserved(kept: &Json) -> Preserved {
    Preserved { branch: text(&kept["branch"]), files: count(&kept["files"]), reason: text(&kept["reason"]), blocked: kept["blocked"].as_bool().unwrap_or(false),
                withheld: count(&kept["withheld"]), unsaved: count(&kept["unsaved"]), unread: count(&kept["unread"]), ..Preserved::default() }
}

fn checkout_result(value: &Json) -> CheckoutResult {
    CheckoutResult {
        confirmed: count(&value["confirmed"]),
        left_alone: paths(&value["left_alone"]),
        removed: LiveResult { removed: paths(&value["removed"]), stripped: paths(&value["stripped"]), unread: paths(&value["unread"]), refused: paths(&value["refused"]), ..LiveResult::default() },
        kept: preserved(&value["kept"]),
        scan_error: text(&value["scan_error"]),
        failure: text(&value["failure"]),
        staged: paths(&value["staged"]),
        unstaged: paths(&value["unstaged"]),
        index_unread: text(&value["index_unread"]),
        settings_left: texts(&value["settings_left"]),
        copies_removed: texts(&value["copies_removed"]),
        copies_left: texts(&value["copies_left"]),
        ..CheckoutResult::default()
    }
}

fn verdict_answer(case: &Json) -> Json {
    let decisions = case["decisions"].as_array().cloned().unwrap_or_default();
    if case["verdict"].is_null() {
        return json!({"record": remediation_record("fallback/repo", None, &decisions)});
    }
    let verdict = verdict(&case["verdict"]);
    let grade = format!("{:?}", verdict.grade());
    json!({"grade": grade, "needs_review": verdict.needs_review(), "acted": verdict.acted(), "plain": render_fix_verdict(&verdict, false),
           "detailed": render_fix_verdict(&verdict, true), "record": remediation_record("fallback/repo", Some(&verdict), &decisions),
           "clauses": checkout_clauses(verdict.checkout, &verdict.checkout_detail)})
}

fn checkout_answer(case: &Json) -> Json {
    let (state, detail) = checkout_of(&checkout_result(&case["result"]));
    json!({"state": checkout_name(state), "removed": detail.removed, "stripped": detail.stripped, "still_in": shown(&detail.still_in),
           "unread": shown(&detail.unread), "reasons": detail.reasons, "notes": detail.notes, "clauses": checkout_clauses(state, &detail)})
}

fn versions(value: &Json) -> BTreeMap<SurrogateText, BTreeSet<String>> {
    value.as_object().into_iter().flatten().map(|(path, ids)| (SurrogateText::from(path.as_str()), texts(ids).into_iter().collect())).collect()
}

fn history_answer(case: &Json) -> Json {
    let env: BTreeMap<OsString, OsString> = case["env"].as_object().into_iter().flatten().map(|(key, value)| (OsString::from(key), OsString::from(text(value)))).collect();
    let git = Git::new(Folders { empty_hooks: PathBuf::from(text(&case["hooks"])), neutral: PathBuf::from(text(&case["neutral"])) }, env);
    let repo = PathBuf::from(text(&case["repo"]));
    let (baseref, fix_branch) = (text(&case["baseref"]), text(&case["fix_branch"]));
    let judge = SampleJudge;
    let stored = StoredContent::new(&git, &repo, &judge);
    match case["op"].as_str() {
        Some("history") => history_json(&history_holds(&git, &repo, &paths(&case["paths"]), &baseref, &stored, &fix_branch)),
        Some("versions") => history_json(&versions_held(&git, &repo, &versions(&case["versions"]), &baseref, &fix_branch)),
        Some("delivered") => {
            let kept = delivered_holds(&GitRepo::new(&repo, &git, None), holds(&case["holds"]), &versions(&case["forms_at"]));
            json!(kept.iter().map(hold_json).collect::<Vec<_>>())
        }
        Some("confirmed") => match confirmed_versions(&GitRepo::new(&repo, &git, None), &SurrogateText::from(text(&case["path"]).as_str()), &stored) {
            Ok(commits) => json!({"commits": commits}),
            Err(unread) => json!({"unread": unread.0}),
        },
        _ => {
            let given = &case["answers"];
            let answers = ArrivalAnswers {
                undecided_files: paths(&given["files"]),
                first_commits: texts(&given["first_commits"]),
                unread: texts(&given["unread"]),
                unread_records: texts(&given["unread_records"]),
                taken: taken(&given["taken"]),
                not_saved: given["not_saved"].as_bool().unwrap_or(false),
                holds_its_history: given["whole"].as_bool().unwrap_or(true),
            };
            arrivals_json(&settled_arrivals(&git, &repo, answers, &baseref, &fix_branch))
        }
    }
}

fn main() {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let case: Json = serde_json::from_str(&line.expect("a line")).expect("a request");
        let answer = match case["op"].as_str() {
            Some("verdict") => verdict_answer(&case),
            Some("checkout") => checkout_answer(&case),
            _ => history_answer(&case),
        };
        writeln!(out, "{answer}").expect("written");
    }
}
