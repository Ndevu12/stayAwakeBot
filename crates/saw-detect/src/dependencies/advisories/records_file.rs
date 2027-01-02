//! Opens an ecosystem's records file as main does: its path built from the manifest's name for it,
//! its content digest, and its lines decoded and split as Python's text reader splits them.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, open_regular};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::encodings::utf8::decode_error_text;
use sha2::{Digest, Sha256};

use super::raised::Raised;
use super::values::shown;
use saw_platform::files::path_of_bytes_lossy;
use saw_utils::encodings::hex::lower_hex;

/// Write a path as Python's `str(path)` writes it: each byte that is not UTF-8 as a lone
/// surrogate. Takes the path. Returns its code points.
fn path_points(path: &Path) -> Vec<u32> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut points = Vec::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        points.extend(chunk.valid().chars().map(u32::from));
        points.extend(chunk.invalid().iter().map(|byte| 0xdc00 | u32::from(*byte)));
    }
    points
}

/// The separator `pathlib` joins with on this system.
const SEPARATOR: u32 = std::path::MAIN_SEPARATOR as u32;

/// Tell whether a code point separates parts of a path as `pathlib` reads it on this system: `/`,
/// and `\` too on Windows. Takes the code point. Returns the answer.
fn is_separator(point: u32) -> bool {
    point == u32::from('/') || point == SEPARATOR
}

/// Tidy a path's text as `pathlib` does: repeated and `.` parts dropped, parts joined with the
/// system's separator. Takes the code points. Returns them tidied.
fn tidied(points: &[u32]) -> Vec<u32> {
    let leading = points.iter().take_while(|point| is_separator(**point)).count();
    let mut out = vec![SEPARATOR; if leading == 2 { 2 } else { leading.min(1) }];
    let parts = points.split(|point| is_separator(*point)).filter(|part| !part.is_empty() && *part != [u32::from('.')]);
    for (index, part) in parts.enumerate() {
        if index > 0 {
            out.push(SEPARATOR);
        }
        out.extend_from_slice(part);
    }
    out
}

/// An ecosystem's records file: where it is and the name main shows for it.
pub struct RecordsFile {
    text: Vec<u32>,
    pub name: String,
}

impl RecordsFile {
    /// Name an ecosystem's records file. Takes the database folder and the ecosystem's name.
    /// Returns the file.
    pub fn of(cache_dir: &Path, ecosystem: &SurrogateText) -> RecordsFile {
        let mut file_name = ecosystem.code_points();
        file_name.extend(".jsonl".chars().map(u32::from));
        let mut joined = if file_name.first().is_some_and(|point| is_separator(*point)) { Vec::new() } else { path_points(&cache_dir.join("records")) };
        if !joined.is_empty() {
            joined.push(SEPARATOR);
        }
        joined.extend_from_slice(&file_name);
        let text = tidied(&joined);
        let last = text.iter().rposition(|point| is_separator(*point)).map_or(0, |separator| separator + 1);
        let name = shown(&SurrogateText::from_code_points(text[last..].to_vec()));
        RecordsFile { text, name }
    }

    /// Return the path Python opens. Returns it, or the UnicodeEncodeError or ValueError Python
    /// raises for a name it cannot hand to the system.
    fn path(&self) -> Result<PathBuf, Raised> {
        let mut bytes = Vec::with_capacity(self.text.len());
        let mut at = 0;
        while at < self.text.len() {
            let point = self.text[at];
            if !(0xd800..=0xdfff).contains(&point) {
                let ch = char::from_u32(point).unwrap_or_default();
                bytes.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                at += 1;
                continue;
            }
            let run_end = at + self.text[at..].iter().take_while(|point| (0xd800..=0xdfff).contains(*point)).count();
            match self.text[at..run_end].iter().position(|point| !(0xdc80..=0xdcff).contains(point)) {
                None => bytes.extend(self.text[at..run_end].iter().map(|point| (point & 0xff) as u8)),
                Some(offset) => return Err(unencodable(&self.text, at + offset, run_end)),
            }
            at = run_end;
        }
        if bytes.contains(&0) {
            return Err(Raised::new("ValueError", "embedded null byte"));
        }
        Ok(path_of_bytes_lossy(&bytes))
    }

    /// Open the file. Returns it, None when it cannot be opened, or the exception Python raises for
    /// its name.
    pub fn open(&self) -> Result<Option<File>, Raised> {
        Ok(open_regular(&self.path()?, Follow::Links, None).ok().map(|(file, _)| file))
    }
}

/// Build the UnicodeEncodeError of writing a run of surrogates as UTF-8. Takes the text and where the
/// run starts and ends. Returns it.
pub fn unencodable(text: &[u32], start: usize, end: usize) -> Raised {
    let why = if end - start == 1 {
        format!("'utf-8' codec can't encode character '\\u{:04x}' in position {start}: surrogates not allowed", text[start])
    } else {
        format!("'utf-8' codec can't encode characters in position {start}-{}: surrogates not allowed", end - 1)
    };
    Raised::new("UnicodeEncodeError", why)
}

/// Hash a file's content and return to its start. Takes the open file. Returns the SHA-256 in
/// lowercase hex, or None when it could not be read.
pub fn digest_and_rewind(file: &mut File) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    file.seek(SeekFrom::Start(0)).ok()?;
    Some(lower_hex(&hasher.finalize()))
}

/// Read an open records file to its end.
pub fn whole_content(mut file: &File) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    file.read_to_end(&mut content).map(|_| content)
}

/// Give the SHA-256 of content in lowercase hex.
pub fn digest_of(content: &[u8]) -> String {
    lower_hex(&Sha256::digest(content))
}

/// Decode content as UTF-8, or give the UnicodeDecodeError that names its first wrong byte.
pub fn decoded(content: Vec<u8>) -> Result<String, Raised> {
    String::from_utf8(content).map_err(|error| Raised::new("UnicodeDecodeError", decode_error_text(error.as_bytes()).unwrap_or_default()))
}
