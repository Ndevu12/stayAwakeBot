//! Python's rules for Windows paths held as text, `ntpath`, on any system.

const SEP: char = '\\';
const ALTSEP: char = '/';
const UNC_PREFIX: &str = "\\\\?\\UNC\\";

/// Tell whether a path is absolute, as `ntpath.isabs` answers. Takes the path. Returns the answer.
pub fn is_absolute(path: &str) -> bool {
    let start: String = path.chars().take(3).map(|c| if c == ALTSEP { SEP } else { c }).collect();
    start.chars().skip(1).take(2).eq([':', SEP]) || start.starts_with("\\\\")
}

/// Split a path into its drive, root and the rest, as `ntpath.splitroot` does. Takes the path.
/// Returns the three parts.
pub fn split_root(path: &str) -> (String, String, String) {
    let chars: Vec<char> = path.chars().collect();
    let normal: Vec<char> = chars.iter().map(|&c| if c == ALTSEP { SEP } else { c }).collect();
    let text = |from: usize, to: usize| chars[from.min(chars.len())..to.min(chars.len())].iter().collect::<String>();
    let whole = || (path.to_string(), String::new(), String::new());
    if normal.first() == Some(&SEP) {
        if normal.get(1) != Some(&SEP) {
            return (String::new(), text(0, 1), text(1, chars.len()));
        }
        let head: String = normal.iter().take(8).collect();
        let start = if head.eq_ignore_ascii_case(UNC_PREFIX) { 8 } else { 2 };
        let Some(index) = find(&normal, start) else { return whole() };
        let Some(second) = find(&normal, index + 1) else { return whole() };
        return (text(0, second), text(second, second + 1), text(second + 1, chars.len()));
    }
    if normal.get(1) == Some(&':') {
        if normal.get(2) == Some(&SEP) {
            return (text(0, 2), text(2, 3), text(3, chars.len()));
        }
        return (text(0, 2), String::new(), text(2, chars.len()));
    }
    (String::new(), String::new(), path.to_string())
}

/// Normalise a path, as `ntpath.normpath` does: forward slashes become backslashes, empty and `.`
/// parts are dropped and each `..` folds into the part before it. Takes the path. Returns it, `.`
/// when nothing is left.
pub fn normalised(path: &str) -> String {
    let path = path.replace(ALTSEP, "\\");
    let (drive, root, rest) = split_root(&path);
    let mut kept: Vec<&str> = Vec::new();
    for part in rest.split(SEP) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            match kept.last() {
                Some(&last) if last != ".." => {
                    kept.pop();
                }
                None if !root.is_empty() => {}
                _ => kept.push(part),
            }
        } else {
            kept.push(part);
        }
    }
    let prefix = format!("{drive}{root}");
    if prefix.is_empty() && kept.is_empty() {
        return ".".to_string();
    }
    format!("{prefix}{}", kept.join("\\"))
}

fn find(chars: &[char], start: usize) -> Option<usize> {
    chars.iter().skip(start).position(|&c| c == SEP).map(|found| found + start)
}
