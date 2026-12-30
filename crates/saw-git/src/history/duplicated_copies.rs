//! Checks that every copy of an object stored more than once holds the bytes its id names.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::time::Instant;

use crate::calls::{INIT_BARE, STORED_OBJECTS};
use crate::history::GitRepo;
use crate::history::copied_store::CopyLimits;
use crate::history::object_hash::ObjectHasher;
use crate::history::store_census::StoredCopy;
use crate::object_batch::batch_header;
use crate::{self as git, Request};
use saw_utils::compression::zlib::ZlibReader;
use saw_utils::encodings::hex::lower_hex;

const CHUNK_BYTES: usize = 1 << 16;
const MOST_LOOSE_HEADER_BYTES: u64 = 64;
const KINDS: [&str; 4] = ["commit", "tree", "blob", "tag"];

/// Check each copy of every duplicated object hashes to its id, each read on its own, and give the bytes the check wrote.
pub fn copies_agree(
    duplicated: &BTreeMap<String, Vec<StoredCopy>>,
    scanned: &GitRepo<'_>,
    folder: &Path,
    format: &str,
    limits: CopyLimits,
    started: Instant,
) -> Result<u64, String> {
    let mut packs: BTreeMap<&Path, Vec<&str>> = BTreeMap::new();
    for (oid, copies) in duplicated {
        for copy in copies {
            match copy {
                StoredCopy::Loose(file) => loose_agrees(file, oid, format, limits, started)?,
                StoredCopy::Packed(pack) => packs.entry(pack).or_default().push(oid),
            }
        }
    }
    let mut written = 0u64;
    for (number, (pack, oids)) in packs.into_iter().enumerate() {
        if oids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(format!("{} names {} twice", pack.display(), oids.windows(2).find(|pair| pair[0] == pair[1]).map_or("", |pair| pair[0])));
        }
        let alone = folder.join(format!("stored-copy-{number}.git"));
        let checked = packed_agree(scanned, &alone, pack, &oids, format, limits, started, &mut written);
        let _ = fs::remove_dir_all(&alone);
        checked?;
    }
    Ok(written)
}

/// Check a loose copy hashes to its id, read by saw from the file itself.
fn loose_agrees(file: &Path, oid: &str, format: &str, limits: CopyLimits, started: Instant) -> Result<(), String> {
    let unread = |error: io::Error| format!("the copy of {oid} in {} could not be read: {error}", file.display());
    let mut inflated = BufReader::new(ZlibReader::new(File::open(file).map_err(unread)?));
    let mut header = Vec::new();
    (&mut inflated).take(MOST_LOOSE_HEADER_BYTES).read_until(0, &mut header).map_err(unread)?;
    let named = header.strip_suffix(b"\0").and_then(|named| std::str::from_utf8(named).ok()).and_then(|named| named.split_once(' '));
    let (kind, size) = named.ok_or_else(|| format!("the copy of {oid} in {} has no object header", file.display()))?;
    let size: u64 = size.parse().map_err(|_| format!("the copy of {oid} in {} names no size", file.display()))?;
    if !KINDS.contains(&kind) {
        return Err(format!("the copy of {oid} in {} names no kind git has", file.display()));
    }
    let mut hash = ObjectHasher::for_format(format).ok_or("the object format is not one git has")?;
    hash.update(&header);
    let read = hashed(&mut inflated, &mut hash, size.saturating_add(1), limits, started).map_err(unread)?;
    if read != size || lower_hex(&hash.finish()) != oid {
        return Err(format!("the copy of {oid} in {} holds other bytes", file.display()));
    }
    Ok(())
}

/// Check each packed copy hashes to its id, read from a repository of saw's own that holds only a copy of that pack.
#[allow(clippy::too_many_arguments)]
fn packed_agree(scanned: &GitRepo<'_>, alone: &Path, pack: &Path, oids: &[&str], format: &str, limits: CopyLimits, started: Instant, written: &mut u64) -> Result<(), String> {
    let shown = alone.display().to_string();
    let made = scanned.git.run(&Request::new(None, INIT_BARE.with(&[format, &shown])));
    if !made.is_ok_and(|done| done.succeeded()) {
        return Err(format!("git could not create a repository at {shown}"));
    }
    git::own(alone);
    let index = pack.with_extension("idx");
    let folder = alone.join("objects").join("pack");
    for (from, name) in [(pack, "copied.pack"), (index.as_path(), "copied.idx")] {
        *written = written.saturating_add(fs::metadata(from).map_err(|error| format!("{} could not be read: {error}", from.display()))?.len());
        if *written > limits.most_bytes {
            return Err("checking the copies outgrew the room it is given".to_string());
        }
        fs::copy(from, folder.join(name)).map_err(|error| format!("{} could not be copied: {error}", from.display()))?;
    }
    let mut request = Request::new(Some(alone), STORED_OBJECTS.call());
    request.stdin = Some(oids.iter().flat_map(|oid| format!("{oid}\n").into_bytes()).collect());
    request.timeout = limits.most_time.saturating_sub(started.elapsed());
    let streaming = scanned.git.stream(scanned.pass, &request).map_err(|error| format!("git did not read {}: {error}", pack.display()))?;
    let mut stream = BufReader::with_capacity(CHUNK_BYTES, streaming.until(started + limits.most_time));
    let unread = |error: io::Error| format!("git could not read {}: {error}", pack.display());
    for oid in oids {
        let mut line = Vec::new();
        stream.read_until(b'\n', &mut line).map_err(unread)?;
        let (given, kind, size) = batch_header(line.strip_suffix(b"\n").unwrap_or(&line)).ok_or_else(|| format!("the copy of {oid} in {} could not be read", pack.display()))?;
        if given != *oid || !KINDS.contains(&kind.as_str()) {
            return Err(format!("the copy of {oid} in {} could not be read", pack.display()));
        }
        let mut hash = ObjectHasher::for_format(format).ok_or("the object format is not one git has")?;
        hash.update(format!("{kind} {size}\0").as_bytes());
        let size = size as u64;
        let read = hashed(&mut (&mut stream).take(size), &mut hash, size, limits, started).map_err(unread)?;
        let mut end = [0u8];
        stream.read_exact(&mut end).map_err(unread)?;
        if read != size || end != *b"\n" || lower_hex(&hash.finish()) != *oid {
            return Err(format!("the copy of {oid} in {} holds other bytes", pack.display()));
        }
    }
    let (finished, complaints) = stream.into_inner().finished_with_complaints();
    if !finished || !complaints.is_empty() {
        return Err(format!("git failed reading the copies in {}", pack.display()));
    }
    Ok(())
}

/// Hash at most a number of bytes from a reader within the copy's time, and give how many it read.
fn hashed(reader: &mut impl Read, hash: &mut ObjectHasher, most: u64, limits: CopyLimits, started: Instant) -> io::Result<u64> {
    let mut chunk = vec![0; CHUNK_BYTES];
    let mut read = 0u64;
    while read < most {
        let got = reader.read(&mut chunk)?;
        if got == 0 {
            break;
        }
        if started.elapsed() > limits.most_time {
            return Err(io::Error::other("it took too long"));
        }
        hash.update(&chunk[..got]);
        read += got as u64;
    }
    Ok(read)
}
