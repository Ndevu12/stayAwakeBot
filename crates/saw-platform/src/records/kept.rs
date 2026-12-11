//! Where saw's records are, and whether it keeps them.

use std::path::{Path, PathBuf};

use crate::programs::git::inside_a_repository::{placement_of, resolved_place, Placement};
use crate::programs::git::{Git, Pass};
use crate::records::NotKept;

/// saw's record folder, the git that tells whether a place lies inside a repository, and the pass
/// git is asked within, if any.
#[derive(Debug, Clone, Copy)]
pub struct Records<'a> {
    folder: &'a Path,
    git: &'a Git,
    pass: Option<&'a Pass>,
}

impl<'a> Records<'a> {
    /// Make the records for a record folder. Takes the folder and the git handle to ask with.
    /// Returns them, asking git outside any pass.
    pub fn new(folder: &'a Path, git: &'a Git) -> Self {
        Records { folder, git, pass: None }
    }

    /// Ask git within a pass. Takes the pass. Returns these records asking within it.
    pub fn within(self, pass: &'a Pass) -> Self {
        Records { pass: Some(pass), ..self }
    }

    /// Return the folder saw keeps its records in.
    pub fn folder(&self) -> &Path {
        self.folder
    }

    /// Name a record in the record folder. Takes the parts of its name. Returns the path.
    pub fn path(&self, parts: &[&str]) -> PathBuf {
        parts.iter().fold(self.folder.to_path_buf(), |path, part| path.join(part))
    }

    /// Tell whether the record folder lies outside every git repository, asked anew each time.
    /// Returns `Ok` for a folder outside them, else `NotKept` carrying what saw says about git.
    pub fn kept(&self) -> Result<(), NotKept> {
        self.outside_every_repository(None)
    }

    /// Tell whether the record folder, and the folder a record lies in once every link to it is
    /// followed, lie outside every git repository, asked anew each time. Takes the record. Returns
    /// `Ok` for folders outside them, else `NotKept` carrying what saw says about git.
    pub fn kept_for(&self, record: &Path) -> Result<(), NotKept> {
        let real = resolved_place(record).ok_or_else(NotKept::default)?;
        self.outside_every_repository(Some(real.parent().unwrap_or(&real)))
    }

    /// Tell whether the record folder and a folder for records lie outside every git repository.
    /// Takes the folder, or none for the record folder alone. Returns `Ok` for folders outside
    /// them, else `NotKept` carrying what saw says about git.
    pub(super) fn outside_every_repository(&self, place: Option<&Path>) -> Result<(), NotKept> {
        let folder = resolved_place(self.folder).ok_or_else(NotKept::default)?;
        let mut places = vec![folder];
        if let Some(place) = place {
            let place = resolved_place(place).ok_or_else(NotKept::default)?;
            if place != places[0] {
                places.push(place);
            }
        }
        for each in &places {
            match placement_of(self.git, self.pass, each) {
                Placement::Outside => {}
                Placement::Inside => return Err(NotKept::default()),
                Placement::Unanswered(error) => return Err(NotKept { git_notice: error.notice() }),
            }
        }
        Ok(())
    }
}
