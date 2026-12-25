//! Writes the findings of the installed-package audit, each as main words it.

use std::collections::HashSet;

use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder, joined};
use saw_utils::safe_text::{SHOWN_PATH_LIMIT, home_shown};

use crate::dependencies::installed::{InstalledPackage, TamperedFile};
use crate::dependencies::advisories::Advisory;
use crate::dependencies::remediation::{advisory_reference, malware_fix};
use crate::matchers::dependency_audit::errors::from_reference;
use crate::matchers::{FilePath, MatcherError, finding_of, name_files_read};
use crate::signatures::Signature;

use super::lockfiles::is_empty;

/// Write a package's version, `?` when it has none. Takes the package. Returns the text, each lone
/// surrogate kept.
pub(super) fn version_or_unknown(package: &InstalledPackage) -> SurrogateText {
    package.version.as_ref().filter(|version| !is_empty(version)).cloned().unwrap_or_else(|| "?".into())
}

/// Start a finding at a path, kept exact when it holds a lone surrogate. Takes the signature and
/// the path. Returns the finding.
pub(super) fn located(signature: &Signature, path: &SurrogateText) -> Finding {
    finding_of(signature, &FilePath::new(path.clone()))
}

/// Start a finding whose evidence saw composed. Takes the signature, the path and the evidence,
/// each kept exact when it holds a lone surrogate. Returns the finding.
pub(super) fn composed(signature: &Signature, path: &SurrogateText, evidence: &SurrogateText) -> Finding {
    let mut finding = located(signature, path);
    finding.evidence = Some(evidence.clone());
    finding.vector = Some(signature.category());
    finding.composed_evidence = true;
    finding
}

/// Report an installed package an advisory names as known-malicious. Takes the advisory and the
/// package. Returns the finding with the fix that removes the package, or why a check stopped.
pub(super) fn malicious(advisory: &Advisory, package: &InstalledPackage) -> Result<Finding, MatcherError> {
    let osv_id = advisory.osv_id.as_ref();
    let version = package.version.clone().unwrap_or(SurrogateText::Text(String::new()));
    let cite = osv_id.filter(|id| !is_empty(id)).map_or_else(|| "".into(), |id| joined([" [".into(), id.view(), "]".into()], ""));
    let evidence = joined([
        package.name.view(),
        "@".into(),
        version.view(),
        " INSTALLED on disk is known-malicious".into(),
        cite.view(),
        " (caught even if the lockfile was not edited)".into(),
    ], "");
    let fix = malware_fix(&package.name, &version, package.ecosystem)?;
    let reference = advisory_reference(osv_id, &advisory.aliases).map_err(from_reference)?;
    let mut finding = composed(&advisory.signature, &package.path, &evidence);
    finding.fix_advice = Some(fix.advice);
    finding.dependency_state = Some(fix.state.to_string());
    finding.fix_command = fix.command;
    finding.package = Some(fix.package);
    finding.package_name = Some(fix.name);
    finding.reference = reference;
    Ok(finding)
}

/// Report a package installed off the lockfile, or at a version it does not list. Takes the
/// signature, the package, the versions the lockfiles list it at, the project whose lockfile was
/// read when it is not this folder, and the home folder. Returns the finding.
pub(super) fn ghost(signature: &Signature, package: &InstalledPackage, listed_at: Option<&HashSet<SurrogateText>>, place: Option<&SurrogateText>, home: &SurrogateText) -> Finding {
    let lockfile = match place {
        None => "the lockfile".to_string(),
        Some(place) => format!("the lockfile in {}", home_shown(place, home, SHOWN_PATH_LIMIT)),
    };
    let (name, version, lockfile) = (&package.name, version_or_unknown(package), SurrogateText::Text(lockfile));
    let evidence = match listed_at.filter(|versions| !versions.is_empty()) {
        Some(versions) => {
            let mut named: Vec<Vec<u32>> = versions.iter().filter(|version| !is_empty(version)).map(SurrogateText::code_points).collect();
            named.sort();
            let mut listed = SurrogateTextBuilder::default();
            for (at, version) in named.iter().enumerate() {
                if at > 0 {
                    listed.push_str(", ");
                }
                version.iter().for_each(|point| listed.push_code_point(*point));
            }
            let listed = listed.finish();
            joined([
                name.view(),
                "@".into(),
                version.view(),
                " is installed, but ".into(),
                lockfile.view(),
                " lists ".into(),
                name.view(),
                " at ".into(),
                listed.view(),
                " — a postinstall may have swapped it".into(),
            ], "")
        }
        None => joined([
            name.view(),
            "@".into(),
            version.view(),
            " is installed but absent from ".into(),
            lockfile.view(),
            " — a postinstall may have dropped it off-lockfile".into(),
        ], ""),
    };
    composed(signature, &package.path, &evidence)
}

/// Report an installed file whose bytes differ from what its package recorded. Takes the
/// signature and the file. Returns the finding.
pub(super) fn tampered(signature: &Signature, file: &TamperedFile) -> Finding {
    let evidence = joined([file.package.view(), format!(": {} — installed file modified after install", file.detail).as_str().into()], "");
    let mut finding = composed(signature, &file.path, &evidence);
    name_files_read(&mut finding, file.record.clone());
    finding
}

/// Report a loader fingerprint in an installed package's file. Takes the signature, the package,
/// the file, whether it is an entry file or another of its files, and the fingerprint. Returns the
/// finding.
pub(super) fn loader(signature: &Signature, package: &InstalledPackage, file: &SurrogateText, kind: &str, hit: &str) -> Finding {
    let evidence = joined([
        package.name.view(),
        "@".into(),
        version_or_unknown(package).view(),
        format!(" {kind} ").as_str().into(),
        file.view(),
        format!(" carries loader fingerprint {hit}").as_str().into(),
    ], "");
    let mut finding = composed(signature, file, &evidence);
    name_files_read(&mut finding, [package.path.clone()]);
    finding
}
