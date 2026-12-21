//! The known-malicious packages a fix removes from the project's manifests: each asked about once, removed only on the operator's yes.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_model::finding::Finding;
use saw_model::scan_report::dependency_actions::{DependencyAction, MALICIOUS, dependency_actions};

use crate::remediation::manifest::{declared_malicious, drop_dependencies, dropping};

/// Asks the operator whether to take one package out of the manifests.
pub type AskToTakeOut<'a> = &'a dyn Fn(&str, &[String], &[String]) -> bool;

/// Chooses the packages to remove, remembering each answer and the packages kept.
pub struct DependencyChooser<'a> {
    ask: Option<AskToTakeOut<'a>>,
    answers: RefCell<BTreeMap<String, bool>>,
    actions: RefCell<BTreeMap<String, BTreeMap<String, DependencyAction>>>,
}

impl<'a> DependencyChooser<'a> {
    /// Choose with the operator's answers, or keep every package when nobody can be asked.
    pub fn new(ask: Option<AskToTakeOut<'a>>) -> DependencyChooser<'a> {
        DependencyChooser { ask, answers: RefCell::default(), actions: RefCell::default() }
    }

    /// Name the packages the operator said to remove among those the findings declare.
    pub fn choose(&self, findings: &[Finding]) -> BTreeSet<String> {
        let declared = declared_malicious(findings);
        for (name, package) in &declared {
            let asked = self.answers.borrow().contains_key(name);
            if !asked {
                let yes = self.ask.is_some_and(|ask| ask(name, &package.versions, &package.manifests));
                self.answers.borrow_mut().insert(name.clone(), yes);
            }
            let mine = findings.iter().filter(|finding| finding.package_name.as_ref().is_some_and(|named| named.with_surrogates_replaced() == *name) && finding.dependency_state.as_deref() == Some(MALICIOUS));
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
pub fn manifest_changes(root: &Path, findings: &[Finding], chosen: &BTreeSet<String>) -> Vec<String> {
    drop_dependencies(root, chosen, Some(&dropping(findings, chosen)))
}
