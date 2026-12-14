//! Words `saw db update` and `saw db status` as main does: what an update wrote or why it stopped,
//! the database's health, and each reason it cannot be relied on.

use saw_model::advisory_cache::{CacheHealth, CacheProblem, ManifestField};
use saw_model::advisory_update::{UpdateStopped, UpdatedEcosystem};
use saw_ui::icons::{FAIL, META};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, plain};

/// Word a finished update. Takes each ecosystem written and the folder to name.
/// Returns the report, without its last line end.
pub fn update_report(updated: &[UpdatedEcosystem], folder: &str) -> String {
    let counts = |name: &str, malicious: usize, vulnerabilities: usize| format!("  {name:<10} {malicious:>6} malicious {META} {vulnerabilities:>6} vulnerabilities");
    let mut lines = vec!["Advisory database updated.".to_string()];
    lines.extend(updated.iter().map(|update| counts(&update.ecosystem, update.malicious, update.vulnerabilities)));
    let malicious = updated.iter().map(|update| update.malicious).sum();
    let vulnerabilities = updated.iter().map(|update| update.vulnerabilities).sum();
    lines.push(counts("total", malicious, vulnerabilities));
    lines.push("  Malicious packages make a scan infected; vulnerable ones are listed as advisories. \
                `saw scan --no-advisories` hides them; `--external` also runs installed auditors."
        .to_string());
    lines.push(format!("cache: {folder}"));
    lines.join("\n")
}

/// Word why an update stopped. Takes it. Returns the line.
pub fn update_stopped(stopped: &UpdateStopped) -> String {
    match stopped {
        UpdateStopped::Refused { text, .. } => format!("saw db update: {text}"),
        UpdateStopped::Failed { exception, text } => format!("saw db update failed: {exception}: {text}"),
    }
}

/// Word a folder that holds no advisory database. Takes the folder. Returns the report.
pub fn absent_report(folder: &str) -> String {
    format!("Advisory DB: not found at {folder}\n  run `saw db update` \u{2014} scans fall back to the inline malware seed until then.")
}

/// Word the health of an advisory database. Takes it. Returns the report, without its last line end.
pub fn health_report(health: &CacheHealth) -> String {
    let integrity = if !health.schema_compatible {
        format!("older format (schema {}) \u{2014} run `saw db update`", health.schema.shown)
    } else if health.integrity_ok {
        "OK".to_string()
    } else {
        format!("FAILED: {}", health.mismatches.join(", "))
    };
    let age = health.age_days.map_or_else(String::new, |age| format!("  ({age} day(s) ago)"));
    let mut lines = vec![
        format!("Advisory DB @ {}", health.folder),
        format!("  snapshot   {}", or_else(&health.snapshot, "(legacy \u{2014} re-run db update)")),
        format!("  generated  {}{age}", or_else(&health.generated_at, "?")),
        format!("  integrity  {integrity}"),
        format!("  totals     {} malicious {META} {} vulnerabilities", health.total_malicious.decimal_text(), health.total_vulnerabilities.decimal_text()),
    ];
    if health.schema_compatible && !health.saved_by_this_saw {
        lines.push("  database   saved by an older saw \u{2014} it can still report an advisory its publisher withdrew; run `saw db update`".to_string());
    }
    lines.extend(health.ecosystems.iter().map(|tally| {
        format!("    {:<10} {:>7} malicious {META} {:>7} vulnerabilities", tally.ecosystem, tally.malicious.decimal_text(), tally.vulnerabilities.decimal_text())
    }));
    lines.join("\n")
}

/// Write a manifest value as main's `value or fallback` does. Takes the value and the fallback.
fn or_else<'a>(field: &'a ManifestField, fallback: &'a str) -> &'a str {
    if field.value.is_truthy() { &field.shown } else { fallback }
}

/// Word one reason the database cannot be relied on. Takes it. Returns the line.
pub fn problem_line(problem: &CacheProblem) -> String {
    match problem {
        CacheProblem::OlderFormat { schema } => format!("{FAIL} advisory DB is an older format (schema {schema}) \u{2014} run `saw db update`."),
        CacheProblem::SavedByOlderSaw => format!(
            "{FAIL} this advisory database was saved by an older saw, so it can still report an advisory its publisher withdrew. Run `saw db update`."
        ),
        CacheProblem::IntegrityFailed => format!("{FAIL} integrity check failed \u{2014} the cache was corrupted or tampered."),
        CacheProblem::SnapshotDiffers { snapshot, required } => format!("{FAIL} snapshot {snapshot} != required {required}."),
        CacheProblem::AgeUnknown => {
            format!("{FAIL} DB age is unknown (missing/invalid generated_at) \u{2014} cannot honor --max-age-days; run `saw db update`.")
        }
        CacheProblem::TooOld { age_days, most_days } => format!("{FAIL} DB is {age_days} day(s) old (> {most_days})."),
    }
}

/// Word a command that stopped on an exception. Takes the command's name, the exception's type and
/// its text. Returns the line.
pub fn did_not_complete(command: &str, exception: &str, text: &str) -> String {
    format!("saw {command}: the command did not complete. {}", plain(&SurrogateText::from(format!("{exception}: {text}").as_str()), PLAIN_LIMIT))
}
