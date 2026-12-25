//! The parts a fix acts with, built over one scan session and its policy.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::Path;

use saw_act::fix::arrival_questions::Asking;
use saw_act::fix::{DependencyChooser, EngineReads, FixEngine, FixParts};
use saw_engine::examiner::checkout::kept_copies::proven;
use saw_engine::policy::Policy;
use saw_engine::scan::{LocalRun, ScanSession};
use saw_git::repository_queries::RepositoryQueries;
use saw_model::fix_report::questions::Resolver;
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The engine's run and fix parts over one session, with the policy's options a fix reads.
pub struct FixKit<'s> {
    session: &'s ScanSession,
    run: LocalRun<'s>,
    engine: FixEngine<'s>,
    keep: Vec<SurrogateText>,
    exclude_dirs: BTreeSet<String>,
    max_file_bytes: u64,
    chooser: DependencyChooser,
}

impl<'s> FixKit<'s> {
    /// Build the parts over a session and its policy, or say why the policy's signatures could not be read.
    pub fn open(session: &'s ScanSession, policy: &'s Policy) -> Result<FixKit<'s>, String> {
        let engine = FixEngine::open(session, policy)?;
        let options = policy.options();
        Ok(FixKit {
            session,
            run: session.local_run(policy, false),
            engine,
            keep: options.keep_dirs.iter().map(SurrogateText::from).collect(),
            exclude_dirs: options.exclude_dirs.clone(),
            max_file_bytes: u64::try_from(options.max_file_bytes).unwrap_or(0),
            chooser: DependencyChooser::default(),
        })
    }

    /// The engine's run of local targets.
    pub fn run(&self) -> &LocalRun<'s> {
        &self.run
    }

    /// Act with the fix parts, stamped and asking the operator through `resolver` when one is given.
    pub fn with_parts<R: Resolver, T>(&self, environment: &Environment, stamp: &str, resolver: Option<&RefCell<R>>, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> T {
        let reads = EngineReads { run: &self.run };
        let git = self.session.git();
        let settings = self.engine.settings.taker(git, self.max_file_bytes);
        let proven_copies = |root: &Path| proven(&RepositoryQueries::new(git, None, root), root);
        let parts = FixParts {
            git,
            scratch: self.session.scratch(),
            reads: &reads,
            judge: &self.engine.judge,
            markers: &self.engine.markers,
            fingerprints: &self.engine.fingerprints,
            exclude_dirs: &self.exclude_dirs,
            keep: &self.keep,
            max_file_bytes: self.max_file_bytes,
            environment,
            stamp,
            settings: &settings,
            chooser: &self.chooser,
            resolver: resolver.map(|resolver| resolver as Asking<'_>),
            proven_copies: &proven_copies,
            cloned_by_saw: false,
        };
        act(&parts)
    }
}
