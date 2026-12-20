//! Copies the bytes git reads for every object the scanned repository stores into a replay repository.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;

use crate::Request;
use crate::calls::{CAT_FILE_DISK_SIZES, CAT_FILE_EVERY_OBJECT, COPY_PACK, INDEX_PACK_COPY};
use crate::history::GitRepo;
use crate::history::object_hash::ObjectHasher;
use crate::history::duplicated_copies::copies_agree;
use crate::history::store_census::census;
use saw_platform::files::storage_reads::StorageReads;
use saw_utils::encodings::hex::lower_hex;

const LEAST_COPY_TIME: Duration = Duration::from_secs(60);
const BYTES_WRITTEN_PER_SECOND: u64 = 16 << 20;
const MOST_TIMES_STORE_SIZE: u64 = 16;
const STORE_SIZE_MARGIN_BYTES: u64 = 64 << 20;
const MOST_SHARE_OF_FREE_SPACE: u64 = 4;
const MOST_SHARE_OF_AVAILABLE_MEMORY: u64 = 8;
const CHUNK_BYTES: usize = 1 << 16;
const COMPRESSION_LEVEL: u32 = 1;
const PACK_HEADER_BYTES: u64 = 12;

/// The most a copy may write and the longest it may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyLimits {
    pub most_bytes: u64,
    pub most_time: Duration,
}

impl CopyLimits {
    /// Give the limits for a copy into a folder: a share of its free space, and of the memory free when the folder keeps files in memory.
    pub fn for_folder(folder: &Path, storage: &dyn StorageReads) -> Option<CopyLimits> {
        let room = storage.available_bytes(folder)? / MOST_SHARE_OF_FREE_SPACE;
        let room = match storage.is_memory_backed(folder)? {
            true => room.min(storage.available_memory_bytes()? / MOST_SHARE_OF_AVAILABLE_MEMORY),
            false => room,
        };
        Some(CopyLimits::of_bytes(room))
    }

    /// Give the limits for a copy that writes at most a given number of bytes.
    pub fn of_bytes(most_bytes: u64) -> CopyLimits {
        CopyLimits { most_bytes, most_time: LEAST_COPY_TIME + Duration::from_secs(most_bytes / BYTES_WRITTEN_PER_SECOND) }
    }

    /// Hold the copy to a few times the size the scanned repository's objects take on disk.
    fn within_store_size(self, store_bytes: u64) -> CopyLimits {
        let most_bytes = store_bytes.saturating_mul(MOST_TIMES_STORE_SIZE).saturating_add(STORE_SIZE_MARGIN_BYTES);
        if most_bytes >= self.most_bytes {
            return self;
        }
        CopyLimits { most_bytes, most_time: CopyLimits::of_bytes(most_bytes).most_time.min(self.most_time) }
    }
}

/// Add up the size on disk git gives for every object the scanned repository stores.
fn store_bytes(scanned: &GitRepo<'_>) -> Option<u64> {
    let (succeeded, text) = scanned.text(CAT_FILE_DISK_SIZES.call())?;
    succeeded.then_some(())?;
    text.split_ascii_whitespace().try_fold(0u64, |total, size| Some(total.saturating_add(size.parse::<u64>().ok()?)))
}

/// The four kinds of object, with the code a pack writes for each.
const KINDS: [(&str, u8); 4] = [("commit", 1), ("tree", 2), ("blob", 3), ("tag", 4)];

/// Why a copy could not be made, and the object git refused as part of a SHA-1 collision attack, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyFailure {
    pub why: String,
    pub collision_attack: Option<String>,
}

/// Copy every object the scanned repository stores into the replay repository, or say why it could not.
pub fn copy_every_object(
    scanned: &GitRepo<'_>,
    scanned_objects: &Path,
    replay: &GitRepo<'_>,
    format: &str,
    limits: Option<CopyLimits>,
    storage: &dyn StorageReads,
) -> Result<(), CopyFailure> {
    let objects = replay.repo.join("objects");
    let mut collision_attack = None;
    let limits = limits.or_else(|| CopyLimits::for_folder(&objects, storage));
    let copied = copied(scanned, scanned_objects, replay, &objects, format, limits, &mut collision_attack);
    copied.map_err(|why| {
        let _ = fs::remove_dir_all(&objects);
        let _ = fs::create_dir_all(objects.join("info"));
        CopyFailure { why, collision_attack }
    })
}

fn copied(
    scanned: &GitRepo<'_>,
    scanned_objects: &Path,
    replay: &GitRepo<'_>,
    objects: &Path,
    format: &str,
    limits: Option<CopyLimits>,
    collision_attack: &mut Option<String>,
) -> Result<(), String> {
    let id_bytes = ObjectHasher::for_format(format).ok_or("the object format is not one git has")?.finish().len();
    let stored = census(scanned_objects, id_bytes).ok_or("its object stores could not be counted")?;
    if !stored.duplicated.is_empty() && stored.beyond_loose_and_packs {
        return Err("it stores some objects more than once".to_string());
    }
    let limits = limits.ok_or("the room in the scratch area could not be read")?;
    let limits = limits.within_store_size(store_bytes(scanned).ok_or("git could not say how much room its objects take")?);
    let started = Instant::now();
    let checking = replay.repo.parent().unwrap_or(&replay.repo);
    let checked = copies_agree(&stored.duplicated, scanned, checking, format, limits, started)
        .map_err(|why| format!("it stores some objects more than once and {why}"))?;
    let path = replay.repo.join(COPY_PACK);
    fs::create_dir_all(objects.join("pack")).map_err(|error| error.to_string())?;
    let pack = OpenOptions::new().read(true).write(true).create_new(true).open(&path).map_err(|error| error.to_string())?;
    let mut copy = Copy { pack, objects: objects.to_path_buf(), format: format.to_string(), count: 0, given: 0, end: 0, written: checked, limits, started };
    copy.write_header(0)?;
    let mut request = Request::new(Some(&scanned.repo), CAT_FILE_EVERY_OBJECT.call());
    request.timeout = limits.most_time;
    let streaming = scanned.git.stream(scanned.pass, &request).map_err(|error| format!("git did not give them: {error}"))?;
    let mut stream = BufReader::with_capacity(CHUNK_BYTES, streaming.until(copy.started + limits.most_time));
    let mut line = Vec::new();
    loop {
        line.clear();
        if copy.started.elapsed() > limits.most_time {
            return Err(format!("it took longer than {}s", limits.most_time.as_secs()));
        }
        if stream.read_until(b'\n', &mut line).map_err(|error| error.to_string())? == 0 {
            break;
        }
        let (oid, kind, size) = header(&line).ok_or_else(|| format!("git gave no object for {}", String::from_utf8_lossy(&line).trim_end()))?;
        copy.object(&mut stream, oid, kind, size)?;
        let mut end = [0u8];
        stream.read_exact(&mut end).map_err(|error| error.to_string())?;
        if end != *b"\n" {
            return Err(format!("git gave {oid} at another size than it named"));
        }
    }
    let (finished, complaints) = stream.into_inner().finished_with_complaints();
    if !finished {
        return Err("git could not give every object".to_string());
    }
    if !complaints.is_empty() {
        return Err(format!("git could not read every object: {}", String::from_utf8_lossy(&complaints).trim_end()));
    }
    if stored.distinct != copy.given {
        return Err("git gave another number of objects than its stores hold".to_string());
    }
    copy.finish(replay, &path, collision_attack)
}

/// Read a `cat-file --batch` header: the object's id, kind and size.
fn header(line: &[u8]) -> Option<(&str, (&'static str, u8), u64)> {
    let text = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let mut words = text.split(' ');
    let (oid, kind, size) = (words.next()?, words.next()?, words.next()?);
    let hexadecimal = matches!(oid.len(), 40 | 64) && oid.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let kind = KINDS.iter().copied().find(|(name, _)| *name == kind)?;
    (words.next().is_none() && hexadecimal).then_some(())?;
    Some((oid, kind, size.parse().ok()?))
}

/// Write a pack entry's header: its kind and size.
fn entry_header(code: u8, mut size: u64) -> Vec<u8> {
    let mut bytes = vec![(code << 4) | (size & 0x0f) as u8];
    size >>= 4;
    while size > 0 {
        *bytes.last_mut().unwrap_or(&mut 0) |= 0x80;
        bytes.push((size & 0x7f) as u8);
        size >>= 7;
    }
    bytes
}

/// The copy being written: its pack, where it keeps objects, the bytes written and the limits.
struct Copy {
    pack: File,
    objects: PathBuf,
    format: String,
    count: u32,
    given: u64,
    end: u64,
    written: u64,
    limits: CopyLimits,
    started: Instant,
}

/// A file write that counts its bytes and refuses any past the copy's limits.
struct Limited<'a> {
    file: &'a mut File,
    written: &'a mut u64,
    limits: CopyLimits,
    started: Instant,
}

impl Write for Limited<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        *self.written = self.written.saturating_add(bytes.len() as u64);
        if *self.written > self.limits.most_bytes {
            return Err(io::Error::other("the copy outgrew the room it is given"));
        }
        if self.started.elapsed() > self.limits.most_time {
            return Err(io::Error::other("the copy took too long"));
        }
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Copy {
    fn limited<'a>(file: &'a mut File, written: &'a mut u64, limits: CopyLimits, started: Instant) -> Limited<'a> {
        Limited { file, written, limits, started }
    }

    fn write_header(&mut self, count: u32) -> Result<(), String> {
        let mut header = b"PACK\0\0\0\x02".to_vec();
        header.extend(count.to_be_bytes());
        self.pack.seek(SeekFrom::Start(0)).and_then(|_| self.pack.write_all(&header)).map_err(|error| error.to_string())?;
        self.end = self.end.max(PACK_HEADER_BYTES);
        Ok(())
    }

    /// Copy one object from the stream into the pack, or into a loose file for bytes that do not hash to its id.
    fn object(&mut self, stream: &mut impl Read, oid: &str, (kind, code): (&str, u8), size: u64) -> Result<(), String> {
        let failed = |error: io::Error| error.to_string();
        self.given += 1;
        let mut hash = ObjectHasher::for_format(&self.format).ok_or("the object format is not one git has")?;
        hash.update(format!("{kind} {size}\0").as_bytes());
        let start = self.end;
        self.pack.seek(SeekFrom::Start(start)).map_err(failed)?;
        let mut sink = Copy::limited(&mut self.pack, &mut self.written, self.limits, self.started);
        sink.write_all(&entry_header(code, size)).map_err(failed)?;
        let mut encoder = ZlibEncoder::new(sink, Compression::new(COMPRESSION_LEVEL));
        let mut chunk = vec![0; CHUNK_BYTES];
        let mut left = size;
        while left > 0 {
            let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(CHUNK_BYTES);
            let read = stream.read(&mut chunk[..wanted]).map_err(failed)?;
            if read == 0 {
                return Err(format!("git gave {oid} short"));
            }
            if self.started.elapsed() > self.limits.most_time {
                return Err("the copy took too long".to_string());
            }
            hash.update(&chunk[..read]);
            encoder.write_all(&chunk[..read]).map_err(failed)?;
            left -= read as u64;
        }
        encoder.finish().map_err(failed)?;
        let after = self.pack.stream_position().map_err(failed)?;
        if lower_hex(&hash.finish()) == oid {
            self.count = self.count.checked_add(1).ok_or("the store holds more objects than one pack can")?;
            self.end = after;
            return Ok(());
        }
        self.loose(oid, kind, size, start + entry_header(code, size).len() as u64)?;
        self.pack.set_len(start).map_err(failed)
    }

    /// Write the object a pack entry holds to a loose file under an id.
    fn loose(&mut self, oid: &str, kind: &str, size: u64, at: u64) -> Result<(), String> {
        let failed = |error: io::Error| error.to_string();
        let folder = self.objects.join(&oid[..2]);
        fs::create_dir_all(&folder).map_err(failed)?;
        let mut file = File::create(folder.join(&oid[2..])).map_err(failed)?;
        let mut source = self.pack.try_clone().map_err(failed)?;
        source.seek(SeekFrom::Start(at)).map_err(failed)?;
        let mut content = ZlibDecoder::new(BufReader::new(source)).take(size);
        let sink = Copy::limited(&mut file, &mut self.written, self.limits, self.started);
        let mut encoder = ZlibEncoder::new(sink, Compression::new(COMPRESSION_LEVEL));
        encoder.write_all(format!("{kind} {size}\0").as_bytes()).map_err(failed)?;
        if io::copy(&mut content, &mut encoder).map_err(failed)? != size {
            return Err(format!("{oid} could not be read back"));
        }
        encoder.finish().map_err(failed)?;
        Ok(())
    }

    /// Close the pack with its count and checksum, and let git index it.
    fn finish(mut self, replay: &GitRepo<'_>, path: &Path, collision_attack: &mut Option<String>) -> Result<(), String> {
        let failed = |error: io::Error| error.to_string();
        if self.count == 0 {
            return fs::remove_file(path).map_err(failed);
        }
        self.pack.set_len(self.end).map_err(failed)?;
        self.write_header(self.count)?;
        let mut checksum = ObjectHasher::for_format(&self.format).ok_or("the object format is not one git has")?;
        self.pack.seek(SeekFrom::Start(0)).map_err(failed)?;
        let mut reading = BufReader::new(&self.pack);
        loop {
            let held = reading.fill_buf().map_err(failed)?;
            if held.is_empty() {
                break;
            }
            checksum.update(held);
            let used = held.len();
            reading.consume(used);
        }
        let checksum = checksum.finish();
        self.pack.seek(SeekFrom::End(0)).and_then(|_| self.pack.write_all(&checksum)).map_err(failed)?;
        let mut indexing = Request::new(Some(&replay.repo), INDEX_PACK_COPY.call());
        indexing.timeout = self.limits.most_time.saturating_sub(self.started.elapsed()).max(Duration::from_secs(1));
        let indexed = match replay.pass {
            Some(pass) => replay.git.run_in(pass, &indexing),
            None => replay.git.run(&indexing),
        };
        match indexed {
            Ok(done) if done.succeeded() => Ok(()),
            Ok(done) => {
                *collision_attack = refused_as_collision_attack(&done.stderr);
                Err(match collision_attack {
                    Some(oid) => format!("git found {oid} to be part of a SHA-1 collision attack"),
                    None => "git could not index the copy".to_string(),
                })
            }
            Err(error) => Err(format!("git could not index the copy: {error}")),
        }
    }
}

/// Name the object git refused as part of a SHA-1 collision attack, from what it printed.
fn refused_as_collision_attack(printed: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(printed);
    let after = text.split_once("collision attack: ")?.1;
    let oid: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
    matches!(oid.len(), 40 | 64).then_some(oid)
}

