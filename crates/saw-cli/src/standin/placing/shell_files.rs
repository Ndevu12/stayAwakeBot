//! Where the stand-in places itself for terminals, and the shell text that turns it on: the folder
//! of links, the activate file, and saw's own block in each shell startup file.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// The shell startup files saw turns the check on in, those present first.
const RC_NAMES: [&str; 3] = [".zshrc", ".bashrc", ".profile"];
const DEFAULT_RC: &str = ".profile";
const BLOCK_BEGIN: &str = "# >>> saw govern >>>";
const BLOCK_END: &str = "# <<< saw govern <<<";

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

/// Give a shell startup file's text with saw's block, and nothing else of saw's, at its end.
pub fn with_block(text: &str, activate: &Path) -> String {
    let mut kept = without_block(text);
    if !kept.is_empty() && !kept.ends_with('\n') {
        kept.push('\n');
    }
    let quoted = single_quoted(&activate.to_string_lossy());
    kept.push_str(&format!("{BLOCK_BEGIN}\n[ -f {quoted} ] && . {quoted}\n{BLOCK_END}\n"));
    kept
}

/// Give a shell startup file's text with every saw block taken out.
pub fn without_block(text: &str) -> String {
    let mut kept = String::new();
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        if bare == BLOCK_BEGIN {
            skipping = true;
        } else if skipping {
            skipping = bare != BLOCK_END;
        } else {
            kept.push_str(line);
        }
    }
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

/// Write a shell startup file's new text over its old in place, through a link at its name,
/// keeping the file, its owner and its mode.
pub fn rewrite_in_place(rc: &Path, text: &str) -> std::io::Result<()> {
    fs::write(rc, text)
}

fn single_quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}
