//! Reads what a checkout of a stored version holds: the Git LFS object a pointer names, in place
//! of the pointer, when the repository keeps that object.

use std::path::PathBuf;

use saw_git::lfs::{POINTER_MAX_BYTES, checked_out_object, local_object, named_object, only_a_pointer, store_of};
use saw_git::own_view::OwnView;

use super::StoredVersions;

impl StoredVersions<'_> {
    /// Read at most some bytes of a path's version, or of the Git LFS object read in its place.
    /// Takes the path and the cap. Returns the bytes and whether there were more, or None.
    pub(super) fn stream(&self, path: &str, cap: usize) -> Option<(Vec<u8>, bool)> {
        let id = self.id_of.get(path)?;
        if self.reads_git_lfs && !self.lfs.objects.borrow().contains_key(id) {
            let (mut data, more) = self.stream_blob(path, id, cap.max(POINTER_MAX_BYTES + 1))?;
            let held = if data.is_empty() { None } else { self.local_object(id, &data) };
            match held {
                Some(object) if data.len() <= POINTER_MAX_BYTES => {
                    self.lfs.objects.borrow_mut().insert(id.clone(), object);
                    if !only_a_pointer(&data) {
                        self.lfs.blobs_beside.borrow_mut().insert(id.clone());
                    }
                }
                held => {
                    if let Some(object) = held {
                        self.lfs.objects_beside.borrow_mut().insert(path.to_string(), object);
                    } else if !data.is_empty() && checked_out_object(&data).is_some() {
                        self.lfs.kept_elsewhere.borrow_mut().insert(path.to_string());
                    }
                    let longer = data.len() > cap;
                    data.truncate(cap);
                    return Some((data, more || longer));
                }
            }
        }
        self.stream_blob(path, id, cap)
    }

    /// Find the local Git LFS object a version names. Takes the version's id and its first bytes.
    /// Returns the object's path, or None.
    fn local_object(&self, id: &str, data: &[u8]) -> Option<PathBuf> {
        if let Some(held) = self.lfs.held.borrow().get(id) {
            return held.clone();
        }
        named_object(data)?;
        let store = self.lfs.store.get_or_init(|| store_of(&OwnView::new(self.access.git, self.access.pass, &self.root)));
        let held = store.as_deref().and_then(|store| local_object(store, data));
        self.lfs.held.borrow_mut().insert(id.to_string(), held.clone());
        held
    }
}
