//! The advisory database the global install tree's package audit matches against, read from saw's
//! cache folder, each warning reading it gives passed on.

use std::path::PathBuf;
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::{cache_status, load_corpus};
use saw_detect::matchers::dependency_audit::StoreFactory;
use saw_detect::signatures::Signature;

/// Build the stores the package audit matches against, over the database in a folder.
pub fn advisory_stores(folder: PathBuf, now: Now, warn: Rc<dyn Fn(&str)>) -> StoreFactory {
    Box::new(move |served: &[Signature]| {
        let (loading, reporting, warn) = (folder.clone(), folder.clone(), Rc::clone(&warn));
        AdvisoryStore::new(
            served,
            Box::new(move || {
                let reading = load_corpus(&loading);
                for warning in &reading.warnings {
                    warn(warning);
                }
                reading.corpus.map(|corpus| corpus.map(Rc::new))
            }),
            Box::new(move || cache_status(&reporting, &now)),
        )
    })
}
