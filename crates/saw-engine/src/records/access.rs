//! Reads and writes records, each only while saw keeps records where it lies.

use std::fs;
use std::path::{Path, PathBuf};

use crate::records::{NotKept, RecordError, Records};
use saw_git::inside_a_repository::resolved_place;
use saw_platform::sandbox::write::{self, AtALink, Mode};

impl Records<'_> {
    /// Read a record's text. Takes its path. Returns the text with each line ending turned into a
    /// newline, or why it was not read: `NotKept` while saw keeps no records there.
    pub fn read_text(&self, record: &Path) -> Result<String, RecordError> {
        self.kept_for(record).map_err(RecordError::NotKept)?;
        let text = fs::read_to_string(record).map_err(RecordError::Read)?;
        Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
    }

    /// Read several records' texts, asking git once whether saw keeps records where each lies: each
    /// is `NotKept` while any of them lies where saw keeps none.
    pub fn read_texts(&self, records: &[PathBuf]) -> Vec<Result<String, RecordError>> {
        let folders: Option<Vec<PathBuf>> = records.iter().map(|record| {
            let real = resolved_place(record)?;
            Some(real.parent().map(Path::to_path_buf).unwrap_or(real))
        }).collect();
        let kept = folders.ok_or_else(NotKept::default).and_then(|folders| self.outside_every_repository_of(&folders));
        records.iter().map(|record| match &kept {
            Ok(()) => fs::read_to_string(record).map(|text| text.replace("\r\n", "\n").replace('\r', "\n")).map_err(RecordError::Read),
            Err(not_kept) => Err(RecordError::NotKept(not_kept.clone())),
        }).collect()
    }

    /// Read a record saw wrote, through the folders it was written through. Takes its path, the
    /// most bytes to read and how its name was written. Returns the bytes, none for anything but a
    /// regular file there, or `NotKept` while saw keeps no records there.
    pub fn read_back(&self, record: &Path, limit: u64, at_a_link: AtALink) -> Result<Option<Vec<u8>>, NotKept> {
        self.kept_for(record)?;
        Ok(write::read_back(record, limit, at_a_link))
    }

    /// Write a record in one step, as `write::replace` writes it. Takes its path, its contents, its
    /// mode and what to do at a link at its name. Returns nothing once it is written and read back
    /// unchanged, or why it was not: `NotKept` while saw keeps no records there, else `Write`.
    pub fn replace(&self, record: &Path, bytes: &[u8], mode: Mode, at_a_link: AtALink) -> Result<(), RecordError> {
        self.kept_for(record).map_err(RecordError::NotKept)?;
        write::replace(record, bytes, mode, at_a_link).map_err(RecordError::Write)
    }

    /// Make a folder for records and every missing folder above it. Takes the folder. Returns
    /// nothing, or why it was not made: `NotKept` while saw keeps no records there.
    pub fn make_folder(&self, folder: &Path) -> Result<(), RecordError> {
        self.outside_every_repository(Some(folder)).map_err(RecordError::NotKept)?;
        write::make_folder(folder, None).map_err(RecordError::Write)
    }
}
