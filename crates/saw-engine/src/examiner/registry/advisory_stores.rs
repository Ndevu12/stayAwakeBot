//! The advisory database the dependency audits match against, loaded once for every store that
//! reads it, as main keeps it by its folder and its manifest's modification time.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::SystemTime;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::dependencies::advisories::store::AdvisoryStore;
use saw_detect::dependencies::advisories::{AdvisoryCorpus, Raised, cache_status, load_corpus};
use saw_detect::matchers::dependency_audit::StoreFactory;
use saw_detect::signatures::Signature;

/// The database in one folder and each index loaded from it, by its manifest's modification time.
pub(super) struct AdvisoryDatabase {
    shared: Rc<Loaded>,
}

struct Loaded {
    folder: PathBuf,
    now: Now,
    warn: Rc<dyn Fn(&str)>,
    by_modified: RefCell<HashMap<SystemTime, Option<Rc<AdvisoryCorpus>>>>,
}

impl AdvisoryDatabase {
    /// Hold the database. Takes its folder, the moment its age is counted to and where each warning
    /// about reading it goes. Returns it.
    pub(super) fn new(folder: PathBuf, now: Now, warn: Rc<dyn Fn(&str)>) -> AdvisoryDatabase {
        AdvisoryDatabase { shared: Rc::new(Loaded { folder, now, warn, by_modified: RefCell::new(HashMap::new()) }) }
    }

    /// Build the builder of the store each audit matches against, over this database. Returns it.
    pub(super) fn stores(&self) -> StoreFactory {
        let shared = Rc::clone(&self.shared);
        Box::new(move |served: &[Signature]| {
            let (loading, reporting) = (Rc::clone(&shared), Rc::clone(&shared));
            AdvisoryStore::new(
                served,
                Box::new(move || loading.index()),
                Box::new(move || cache_status(&reporting.folder, &reporting.now)),
            )
        })
    }
}

impl Loaded {
    /// Load the index, or take the one already loaded from the same manifest. Returns it, None when
    /// there is no manifest or the database cannot be used, or the exception loading raised.
    fn index(&self) -> Result<Option<Rc<AdvisoryCorpus>>, Raised> {
        let manifest = self.folder.join("manifest.json");
        let Ok(modified) = std::fs::metadata(&manifest).and_then(|metadata| metadata.modified()) else {
            return Ok(None);
        };
        if let Some(index) = self.by_modified.borrow().get(&modified) {
            return Ok(index.clone());
        }
        let reading = load_corpus(&self.folder);
        for warning in &reading.warnings {
            (self.warn)(warning);
        }
        let index = reading.corpus?.map(Rc::new);
        self.by_modified.borrow_mut().insert(modified, index.clone());
        Ok(index)
    }
}
