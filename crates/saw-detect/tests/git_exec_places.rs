//! Tests for how the git grading compares and writes paths.

use std::path::Path;

use saw_detect::matchers::git_exec_surface::{relative_to, shown_path, shown_text};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Write text in the form the grading writes. Takes the text. Returns it.
fn text(written: &str) -> SurrogateText {
    SurrogateText::from(written)
}

#[test]
fn a_path_is_written_as_python_writes_a_path() {
    assert_eq!(shown_text(Path::new("/opt//repo/./x/")), text("/opt/repo/x"));
    assert_eq!(shown_text(Path::new("//opt/x")), text("//opt/x"));
    assert_eq!(shown_text(Path::new("///opt/x")), text("/opt/x"));
    assert_eq!(shown_text(Path::new("a/../b")), text("a/../b"));
    assert_eq!(shown_text(Path::new("")), text("."));
}

#[test]
fn a_path_is_relative_only_to_a_folder_it_sits_in() {
    assert_eq!(relative_to(Path::new("/opt/repo/.git/config"), Path::new("/opt/repo")), Some(text(".git/config")));
    assert_eq!(relative_to(Path::new("/opt/repo"), Path::new("/opt/repo")), Some(text(".")));
    assert_eq!(relative_to(Path::new("/opt/repository"), Path::new("/opt/repo")), None);
    assert_eq!(relative_to(Path::new("//opt/repo/x"), Path::new("/opt/repo")), None);
}

#[test]
fn a_path_outside_the_folder_names_the_home_folder_with_a_tilde() {
    let home = Path::new("/opt/home");
    assert_eq!(shown_path(Path::new("/opt/repo/.git/../x"), Path::new("/opt/repo"), home), text("x"));
    assert_eq!(shown_path(Path::new("/opt/home/bin/tool"), Path::new("/opt/repo"), Path::new("/opt/home/")), text("~/bin/tool"));
    assert_eq!(shown_path(Path::new("/srv/x"), Path::new("/opt/repo"), home), text("/srv/x"));
}

#[cfg(unix)]
mod names_that_are_not_utf8 {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use saw_detect::matchers::git_exec_surface::{relative_to, shown_path};
    use saw_utils::encodings::surrogate_text::SurrogateText;

    /// Name a path by its bytes. Takes them. Returns the path.
    fn path(bytes: &[u8]) -> &Path {
        Path::new(OsStr::from_bytes(bytes))
    }

    /// Write text as Python holds it, each byte that is not UTF-8 a lone surrogate. Takes the code
    /// points. Returns the text.
    fn held(points: &[u32]) -> SurrogateText {
        SurrogateText::from_code_points(points.to_vec())
    }

    #[test]
    fn a_folder_is_told_apart_from_a_look_alike_written_with_a_replacement_character() {
        let root = path(b"/opt/r\xff");
        assert_eq!(relative_to(path("/opt/r\u{fffd}/.git/config".as_bytes()), root), None);
        let inside = relative_to(path(b"/opt/r\xff/.git/e\xff.cfg"), root);
        assert_eq!(inside, Some(held(&[0x2e, 0x67, 0x69, 0x74, 0x2f, 0x65, 0xdcff, 0x2e, 0x63, 0x66, 0x67])));
    }

    #[test]
    fn a_finding_path_keeps_every_byte_of_its_name() {
        let shown = shown_path(path(b"/opt/r\xff/h\xff/post-checkout"), path(b"/opt/r\xff"), Path::new("/opt/home"));
        assert_eq!(shown, held(&[0x68, 0xdcff, 0x2f, 0x70, 0x6f, 0x73, 0x74, 0x2d, 0x63, 0x68, 0x65, 0x63, 0x6b, 0x6f, 0x75, 0x74]));
        let outside = shown_path(path(b"/opt/home/x\xff"), path(b"/opt/r\xff"), Path::new("/opt/home"));
        assert_eq!(outside, held(&[0x7e, 0x2f, 0x78, 0xdcff]));
    }
}
