//! Paths in a commit's tree: their folder and their file name.

use saw_utils::encodings::surrogate_text::SurrogateText;

/// Give the folder a path is in, as POSIX names it: empty for a bare name.
pub fn folder_of(path: &SurrogateText) -> SurrogateText {
    let points = path.code_points();
    let slash = u32::from(b'/');
    let cut = points
        .iter()
        .rposition(|point| *point == slash)
        .map_or(0, |at| at + 1);
    let head = &points[..cut];
    if head.iter().all(|point| *point == slash) {
        return SurrogateText::from_code_points(head.to_vec());
    }
    let kept = head
        .iter()
        .rposition(|point| *point != slash)
        .map_or(0, |at| at + 1);
    SurrogateText::from_code_points(head[..kept].to_vec())
}

/// Give a path's last name, empty when it has none.
pub fn name_of(path: &SurrogateText) -> SurrogateText {
    let points = path.code_points();
    let mut parts = points.split(|point| *point == u32::from(b'/'));
    let last = parts
        .rfind(|part| !part.is_empty() && *part != [u32::from(b'.')])
        .unwrap_or_default();
    SurrogateText::from_code_points(last.to_vec())
}

/// Tell whether a path is a folder or lies under it.
pub fn is_within(path: &SurrogateText, folder: &SurrogateText) -> bool {
    let (path, folder) = (path.code_points(), folder.code_points());
    path == folder
        || (path.len() > folder.len()
            && path.starts_with(&folder)
            && path[folder.len()] == u32::from(b'/'))
}
