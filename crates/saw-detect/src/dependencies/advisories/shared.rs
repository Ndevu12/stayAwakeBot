//! The advisory database of one run, loaded once for every worker and every audit that matches against it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use crate::signatures::Signature;

use super::corpus::AdvisoryCorpus;
use super::iso_time::Now;
use super::loading::load_corpus;
use super::raised::Raised;
use super::status::database_age;
use super::store::{AdvisoryStore, StoreFactory};

/// The database in one folder, with what each of its manifests loaded, by the manifest's modification time.
pub struct SharedAdvisories {
    folder: PathBuf,
    now: Now,
    loaded: Mutex<HashMap<SystemTime, Option<Arc<AdvisoryCorpus>>>>,
}

impl SharedAdvisories {
    /// Share the database in a folder, its age counted to a moment.
    pub fn in_folder(folder: PathBuf, now: Now) -> Arc<SharedAdvisories> {
        Arc::new(SharedAdvisories { folder, now, loaded: Mutex::default() })
    }

    /// Build the stores an audit matches against, each warning a load gives passed to `warn`.
    pub fn stores(self: &Arc<Self>, warn: Rc<dyn Fn(&str)>) -> StoreFactory {
        let shared = Arc::clone(self);
        Box::new(move |served: &[Signature]| {
            let (loading, aged, warn) = (Arc::clone(&shared), Arc::clone(&shared), Rc::clone(&warn));
            AdvisoryStore::new(served, Box::new(move || loading.corpus(&*warn)), Box::new(move || database_age(&aged.folder, &aged.now)))
        })
    }

    /// Load the database, or give what the same manifest loaded before. A worker that asks while
    /// another loads waits for it. A load that fails is tried again by the next one that asks.
    fn corpus(&self, warn: &dyn Fn(&str)) -> Result<Option<Arc<AdvisoryCorpus>>, Raised> {
        let Ok(modified) = std::fs::metadata(self.folder.join("manifest.json")).and_then(|manifest| manifest.modified()) else {
            return Ok(None);
        };
        let mut loaded = self.loaded.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(corpus) = loaded.get(&modified) {
            return Ok(corpus.clone());
        }
        let reading = load_corpus(&self.folder);
        reading.warnings.iter().for_each(|warning| warn(warning));
        let corpus = reading.corpus?.map(Arc::new);
        loaded.insert(modified, corpus.clone());
        Ok(corpus)
    }
}
