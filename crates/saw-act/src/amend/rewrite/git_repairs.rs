//! The plan's in-place repairs in the form the git rebuild takes: checks and corrections on file bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use saw_git::write::rebuild::commit_steps::RepairLimits;
use saw_git::write::replacement::carried_forward::{Corrector, RemovalSteps, Repair};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::past::History;
use super::plan_state::{Plan, TextCorrection};
use crate::amend::plan::TextCheck;

/// A text correction applied to file bytes: none when the bytes are not text.
struct TextCorrector<'a>(TextCorrection<'a>);

impl Corrector for TextCorrector<'_> {
    fn correct(&self, content: &[u8]) -> Option<Vec<u8>> {
        (self.0)(std::str::from_utf8(content).ok()?).map(String::into_bytes)
    }
}

/// A text check applied to file bytes.
type ByteCheck<'a> = Box<dyn Fn(&[u8]) -> bool + 'a>;

/// Check bytes with a text check.
fn on_bytes<'a>(carries: TextCheck<'a>) -> ByteCheck<'a> {
    Box::new(move |content: &[u8]| carries(&String::from_utf8_lossy(content)))
}

/// Each repaired path's check and correction, and where a repair applies only in part.
pub struct GitRepairs<'a> {
    repairs: BTreeMap<SurrogateText, (ByteCheck<'a>, TextCorrector<'a>)>,
    limits: BTreeMap<SurrogateText, (BTreeSet<String>, ByteCheck<'a>)>,
}

impl<'a> GitRepairs<'a> {
    /// Take the plan's repairs and the history's limits on them.
    pub fn new(plan: &Plan<'a>, history: &History<'a>) -> GitRepairs<'a> {
        let repairs = plan.clean.iter().map(|(path, step)| (path.clone(), (on_bytes(Rc::clone(&step.carries)), TextCorrector(Rc::clone(&step.corrector))))).collect();
        let limits = history.clean_in.iter().map(|(path, (region, exact))| (path.clone(), (region.clone(), on_bytes(Rc::clone(exact))))).collect();
        GitRepairs { repairs, limits }
    }

    /// The steps each rebuilt commit takes besides its carried corrections.
    pub fn steps(&self, plan: &Plan<'_>) -> RemovalSteps<'_> {
        RemovalSteps {
            remove: plan.removals.blobs.clone(),
            purge: plan.purges.paths.clone(),
            substitute: plan.substitutes.by_path.iter().map(|(path, (former, entry))| (path.clone(), (former.clone(), Some(entry.clone())))).collect(),
            clean: self.repairs.iter().map(|(path, (carries, corrector))| (path.clone(), Repair { carries: &**carries, corrector })).collect(),
        }
    }

    /// Where a repair's narrowed check applies outside the part of the rewrite it was found in.
    pub fn limits(&self) -> RepairLimits<'_> {
        self.limits.iter().map(|(path, (region, exact))| (path.clone(), (region.clone(), &**exact as &dyn Fn(&[u8]) -> bool))).collect()
    }
}
