//! Answers requests read one per line in JSON: loads the signatures and runs the matchers over the
//! files a request names, orders versions, reads lockfiles, reads the advisory database a request
//! names, and asks the taint and obfuscation analyses about texts.

mod advisories;
mod dependency_audit;
mod git_exec;
mod installed;
mod installed_package_audit;
mod git_history;
mod obfuscation;
mod resolvers;
mod snapshot;
mod taint;
mod texts;
mod versions;

use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_detect::matchers::compose::ComposeMatcher;
use saw_detect::matchers::config_secret::ConfigSecretMatcher;
use saw_detect::matchers::dockerfile::DockerfileMatcher;
use saw_detect::matchers::known_file::KnownFileMatcher;
use saw_detect::matchers::kubernetes::KubernetesMatcher;
use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::credential_shape::CredentialShapeMatcher;
use saw_detect::matchers::destructive::DestructiveMatcher;
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::git_exec_surface::GitExecSurfaceMatcher;
use saw_detect::matchers::heuristic::HeuristicMatcher;
use saw_detect::matchers::logged_credential::LoggedCredentialMatcher;
use saw_detect::matchers::npm_manifest::NpmManifestMatcher;
use saw_detect::matchers::obfuscation::ObfuscationMatcher;
use saw_detect::matchers::structural::StructuralMatcher;
use saw_detect::matchers::symlink::SymlinkMatcher;
use saw_detect::matchers::task_package_script::TaskPackageScriptMatcher;
use saw_detect::matchers::workflow::WorkflowMatcher;
use saw_detect::matchers::Matcher;
use saw_detect::obfuscation::analyze_file;
use saw_detect::signatures::load_signatures;
use saw_detect::taint::detect_destructive;

use snapshot::snapshot;

fn stand_in_dependency_cache(resolved: &std::path::Path) -> bool {
    resolved.components().any(|part| part.as_os_str() == "dependency-cache")
}

fn scan_answer(request: &Json) -> Json {
    let path = request["signatures"].as_str().map(Path::new);
    let signatures = match load_signatures(path) {
        Ok(signatures) => signatures,
        Err(error) => return json!({"error": error.0}),
    };
    let exec_sink = request["exec_sink"].as_bool() == Some(true);
    let corroborators = || Corroborators::new(Box::new(move |_| Ok(exec_sink)));
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let name = request["matcher"].as_str().unwrap_or_default();
    let matcher: Box<dyn Matcher> = match name {
        "content" => Box::new(ContentMatcher::new(corroborators())),
        "filename" => Box::new(FilenameMatcher),
        "npm-manifest" => Box::new(NpmManifestMatcher),
        "destructive" => Box::new(DestructiveMatcher::new(Box::new(detect_destructive), request["ephemeral_runner"].as_bool() == Some(true))),
        "obfuscation" => Box::new(ObfuscationMatcher::new(Box::new(analyze_file), corroborators(), every)),
        "heuristic" => Box::new(HeuristicMatcher::new(Box::new(analyze_file), corroborators(), every)),
        "symlink" => Box::new(SymlinkMatcher::new(Box::new(stand_in_dependency_cache))),
        "task-package-script" => Box::new(TaskPackageScriptMatcher::new(corroborators(), every)),
        "workflow-yaml" => Box::new(WorkflowMatcher),
        "config-secret" => Box::new(ConfigSecretMatcher),
        "credential-shape" => Box::new(CredentialShapeMatcher),
        "logged-credential" => Box::new(LoggedCredentialMatcher),
        "known-file" => Box::new(KnownFileMatcher),
        "dockerfile" => Box::new(DockerfileMatcher),
        "kubernetes-yaml" => Box::new(KubernetesMatcher),
        "compose-yaml" => Box::new(ComposeMatcher),
        "structural-json" => Box::new(StructuralMatcher::new(corroborators(), every)),
        "git-exec-surface" => {
            Box::new(GitExecSurfaceMatcher::new(corroborators(), every, git_exec::stand_in_saws_own_hooks(), Box::new(analyze_file)))
        }
        other => return json!({"error": format!("no matcher {other}")}),
    };
    let served: Vec<_> = signatures.for_matcher(name).to_vec();
    let folder = snapshot(request);
    let found = match matcher.scan(&folder, &served) {
        Ok(findings) => Json::Array(
            findings
                .into_iter()
                .map(|found| {
                    let mut finding = serde_json::to_value(&found.finding).unwrap_or(Json::Null);
                    finding["matched_text"] = found.matched_text.map_or(Json::Null, Json::String);
                    finding
                })
                .collect(),
        ),
        Err(error) => return json!({"error": error.to_string()}),
    };
    if request["git_exec"].is_object() { json!({"findings": found, "unread": folder.unread.take()}) } else { found }
}

fn signatures_answer(request: &Json) -> Json {
    match load_signatures(request["path"].as_str().map(Path::new)) {
        Ok(signatures) => {
            let groups: Vec<(&String, Vec<&saw_utils::data_value::Value>)> =
                signatures.groups().iter().map(|(matcher, group)| (matcher, group.iter().map(|signature| signature.fields()).collect())).collect();
            serde_json::to_string(&groups).map_or(Json::Null, Json::String)
        }
        Err(error) => json!({"error": error.0}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let answer = match request["kind"].as_str() {
            Some("scan") => scan_answer(&request),
            Some("signatures") => signatures_answer(&request),
            Some("installed") => installed::installed_answer(&request),
            Some("installed_layout") => installed::layout_answer(&request),
            Some("dependency_cache") => installed::dependency_cache_answer(&request),
            Some("installed-package-audit") => installed_package_audit::audit_answer(&request),
            Some("advisory-corpus") => advisories::corpus_answer(&request),
            Some("advisory-status") => advisories::status_answer(&request),
            Some("osv-record") => advisories::osv_answer(&request),
            Some("iso-ages") => advisories::ages_answer(&request),
            Some("advisory-store") => advisories::store_answer(&request),
            Some("versions") => versions::versions_answer(&request),
            Some("taint") => taint::answer(&request),
            Some("obfuscation") => obfuscation::answer(&request),
            Some("resolvers") => resolvers::resolvers_answer(&request),
            Some("dependency-audit") => match load_signatures(request["signatures"].as_str().map(Path::new)) {
                Ok(signatures) => dependency_audit::answer(&request, &signatures),
                Err(error) => json!({"error": error.0}),
            },
            Some("git-history") => match load_signatures(request["signatures"].as_str().map(Path::new)) {
                Ok(signatures) => git_history::answer(&request, &signatures),
                Err(error) => json!({"error": error.0}),
            },
            _ => texts::text_answer(&request).unwrap_or_else(|| json!({"error": "unknown request"})),
        };
        let _ = writeln!(out, "{answer}");
    }
}
