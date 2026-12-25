//! The file extensions saw reads in each way: code, source, dense text and binary formats.

/// The extensions of files that run as code.
pub const CODE_EXTS: [&str; 21] = [
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".sh", ".bash", ".zsh", ".py", ".rb", ".php", ".go", ".rs", ".bat", ".cmd",
    ".ps1", ".psm1", ".json",
];

/// The extensions of source files beyond code.
const MORE_SOURCE_EXTS: [&str; 9] = [".vue", ".svelte", ".md", ".yml", ".yaml", ".html", ".htm", ".css", ".map"];

/// The extensions of text formats that often hold one long line.
pub const DENSE_TEXT_EXTS: [&str; 14] = [".svg", ".svgz", ".scss", ".sass", ".less", ".xml", ".csv", ".tsv", ".json5", ".toml", ".ini", ".txt", ".rst", ".lock"];

/// The extensions of fonts, each with where its magic bytes sit and what they are.
pub const FONT_MAGIC: [(&str, usize, &[u8]); 5] =
    [(".woff2", 0, b"wOF2"), (".woff", 0, b"wOFF"), (".ttf", 0, b"\x00\x01\x00\x00"), (".otf", 0, b"OTTO"), (".eot", 34, b"LP")];

/// The extensions of images and other binary formats, each with where its magic bytes sit and what
/// they are.
pub const BINARY_MAGIC: [(&str, usize, &[u8]); 9] = [
    (".png", 0, b"\x89PNG\r\n\x1a\n"),
    (".jpg", 0, b"\xff\xd8\xff"),
    (".jpeg", 0, b"\xff\xd8\xff"),
    (".gif", 0, b"GIF8"),
    (".webp", 0, b"RIFF"),
    (".bmp", 0, b"BM"),
    (".ico", 0, b"\x00\x00\x01\x00"),
    (".wasm", 0, b"\x00asm"),
    (".pdf", 0, b"%PDF-"),
];

/// Tell whether an extension is a source extension. Takes the extension. Returns the answer.
pub fn is_source_ext(ext: &str) -> bool {
    CODE_EXTS.contains(&ext) || MORE_SOURCE_EXTS.contains(&ext)
}

/// Return a path's extension, from its last dot, in lower case. Takes the path. Returns the
/// extension, empty for a path without a dot.
pub fn extension_of(path: &str) -> String {
    path.rfind('.').map(|dot| path[dot..].to_lowercase()).unwrap_or_default()
}
