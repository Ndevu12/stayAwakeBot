//! The known-malicious packages a fix removes from the project's manifests: each asked about once, removed only on the operator's yes.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use saw_model::finding::Finding;
use saw_model::fix_report::questions::{Answer, DependencyQuestion, Question, TAKE_OUT};
use saw_model::scan_report::dependency_actions::{DependencyAction, MALICIOUS, dependency_actions};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrival_questions::Asking;
use crate::remediation::manifest::{declared_malicious, drop_dependencies, dropping, proposed_text};

/// Chooses the packages to remove, remembering each answer and the packages kept.
#[derive(Default)]
pub struct DependencyChooser {
    answers: RefCell<BTreeMap<SurrogateText, bool>>,
    actions: RefCell<BTreeMap<SurrogateText, BTreeMap<String, DependencyAction>>>,
}

/// Ask the operator whether to take one package out of the manifests, each in the folder that holds it, yes only on a take-out answer.
fn said_yes(resolver: Asking<'_>, root_of: &dyn Fn(&SurrogateText) -> PathBuf, name: &SurrogateText, versions: &[String], manifests: &[SurrogateText]) -> bool {
    let names = BTreeSet::from([name.clone()]);
    let proposed = manifests.iter().filter_map(|path| proposed_text(&root_of(path), path, &names).map(|text| (path.with_surrogates_replaced(), text))).collect();
    let declared_in = manifests.iter().map(SurrogateText::with_surrogates_replaced).collect();
    let question = DependencyQuestion { name: name.with_surrogates_replaced(), versions: versions.to_vec(), declared_in, proposed };
    matches!(resolver.borrow_mut().resolve(&Question::Dependency(question)), Answer::Dependency(answer) if answer.action == TAKE_OUT)
}

impl DependencyChooser {
    /// Name the packages the operator said to remove among those the findings declare, keeping every package when nobody can be asked.
    pub fn choose(&self, findings: &[Finding], root_of: &dyn Fn(&SurrogateText) -> PathBuf, resolver: Option<Asking<'_>>) -> BTreeSet<SurrogateText> {
        let declared = declared_malicious(findings);
        for (name, package) in &declared {
            let asked = self.answers.borrow().contains_key(name);
            if !asked {
                let yes = resolver.is_some_and(|resolver| said_yes(resolver, root_of, name, &package.versions, &package.manifests));
                self.answers.borrow_mut().insert(name.clone(), yes);
            }
            let mine = findings.iter().filter(|finding| finding.package_name.as_ref().is_some_and(|named| named == name) && finding.dependency_state.as_deref() == Some(MALICIOUS));
            for action in dependency_actions(mine).malicious {
                self.actions.borrow_mut().entry(name.clone()).or_default().entry(action.package.clone()).or_insert(action);
            }
        }
        let answers = self.answers.borrow();
        declared.keys().filter(|name| answers.get(*name).copied().unwrap_or(false)).cloned().collect()
    }

    /// List the packages kept or not asked about, each with the command that removes it.
    pub fn kept(&self) -> Vec<DependencyAction> {
        let answers = self.answers.borrow();
        let actions = self.actions.borrow();
        actions.iter().filter(|(name, _)| !answers.get(*name).copied().unwrap_or(false)).flat_map(|(_, each)| each.values().cloned()).collect()
    }
}

/// Drop the chosen packages from the manifests they were found in under a checkout, giving those rewritten.
pub fn manifest_changes(root: &Path, findings: &[Finding], chosen: &BTreeSet<SurrogateText>) -> Vec<SurrogateText> {
    drop_dependencies(root, chosen, Some(&dropping(findings, chosen)))
}
