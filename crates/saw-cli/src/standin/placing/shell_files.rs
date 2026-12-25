//! Where the stand-in places itself for terminals, and the shell text that turns it on: the folder
//! of links, the activate file, and saw's own block in each shell startup file.

use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The shell startup files saw turns the check on in, those present first.
const RC_NAMES: [&str; 3] = [".zshrc", ".bashrc", ".profile"];
const DEFAULT_RC: &str = ".profile";
const BLOCK_BEGIN: &[u8] = b"# >>> saw govern >>>";
const BLOCK_END: &[u8] = b"# <<< saw govern <<<";

/// Give the home folder `HOME` names, none when it is unset or empty.
pub fn home() -> Option<PathBuf> {
    env::var_os("HOME").filter(|home| !home.is_empty()).map(PathBuf::from)
}

/// Give the folder of links that stand in for git and gh.
pub fn shim_dir() -> Option<PathBuf> {
    govern_dir().map(|govern| govern.join("bin"))
}

/// Give the file a shell sources to turn the check on.
pub fn activate_path() -> Option<PathBuf> {
    govern_dir().map(|govern| govern.join("activate.sh"))
}

fn govern_dir() -> Option<PathBuf> {
    let config = env::var_os("XDG_CONFIG_HOME").filter(|config| !config.is_empty()).map(PathBuf::from).or_else(|| home().map(|home| home.join(".config")));
    config.map(|config| config.join("saw").join("govern"))
}

/// Write the activate file: put the links first on PATH once, and name saw and system mode.
pub fn activate_text(shim: &Path, saw: &str) -> String {
    format!(
        "# Written by `saw govern install`. Checks an incoming git or GitHub update before it\n\
         # lands in the folder you are working in. Remove it with `saw govern uninstall`.\n\
         _saw_shim={shim}\n\
         case \":$PATH:\" in\n\
         \x20\x20*\":$_saw_shim:\"*) ;;\n\
         \x20\x20*) PATH=\"$_saw_shim:$PATH\" ;;\n\
         esac\n\
         export PATH\n\
         export SAW_GOVERN_SYSTEM=1\n\
         export SAW_BIN={saw}\n\
         unset _saw_shim\n",
        shim = single_quoted(&shim.to_string_lossy()),
        saw = single_quoted(saw),
    )
}

/// Give a shell startup file's content with saw's block, and nothing else of saw's, at its end.
pub fn with_block(content: &[u8], activate: &Path) -> Vec<u8> {
    let mut kept = without_block(content);
    if !kept.is_empty() && !kept.ends_with(b"\n") {
        kept.push(b'\n');
    }
    let quoted = single_quoted(&activate.to_string_lossy());
    let turned_on = format!("[ -f {quoted} ] && . {quoted}");
    kept.extend([BLOCK_BEGIN, turned_on.as_bytes(), BLOCK_END, b""].join(&b'\n'));
    kept
}

/// Give a shell startup file's content with every whole saw block taken out.
pub fn without_block(content: &[u8]) -> Vec<u8> {
    let (mut kept, mut block) = (Vec::new(), Vec::new());
    for line in content.split_inclusive(|byte| *byte == b'\n') {
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        let bare = bare.strip_suffix(b"\r").unwrap_or(bare);
        if bare == BLOCK_BEGIN {
            kept.append(&mut block);
            block.extend(line);
        } else if block.is_empty() {
            kept.extend(line);
        } else if bare == BLOCK_END {
            block.clear();
        } else {
            block.extend(line);
        }
    }
    kept.append(&mut block);
    kept
}

/// List the shell startup files to turn the check on in: those present, else `.profile` when one
/// may be made.
pub fn rc_targets(make_default: bool) -> Vec<PathBuf> {
    let Some(home) = home() else { return Vec::new() };
    let present: Vec<PathBuf> = RC_NAMES.iter().map(|name| home.join(name)).filter(|path| path.is_file()).collect();
    if !present.is_empty() || !make_default {
        present
    } else {
        vec![home.join(DEFAULT_RC)]
    }
}

/// List every shell startup file saw may have turned the check on in.
pub fn every_rc() -> Vec<PathBuf> {
    home().map(|home| RC_NAMES.iter().map(|name| home.join(name)).collect()).unwrap_or_default()
}

/// Change a shell startup file in place, through a link at its name, keeping the file, its owner and its mode. Tells whether it
/// changed, and gives an error for one saw could not read or write.
pub fn change_in_place(rc: &Path, changed: impl Fn(&[u8]) -> Vec<u8>) -> std::io::Result<bool> {
    let mut old = Vec::new();
    match fs::File::open(rc) {
        Ok(mut file) => drop(file.read_to_end(&mut old)?),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let new = changed(&old);
    if new == old {
        return Ok(false);
    }
    let same = old.iter().zip(&new).take_while(|(here, there)| here == there).count();
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(false).open(rc)?;
    write_from(&mut file, same, &new).inspect_err(|_| drop(write_from(&mut file, same, &old)))?;
    Ok(true)
}

/// Make a file hold some content, given how many of its first bytes it holds already.
fn write_from(file: &mut fs::File, same: usize, content: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(same as u64))?;
    file.write_all(&content[same..])?;
    file.set_len(content.len() as u64)
}

fn single_quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}
