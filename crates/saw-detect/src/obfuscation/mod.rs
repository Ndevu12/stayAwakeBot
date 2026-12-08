//! What the matchers ask of the obfuscation analysis: where packed code is expected, which files
//! are authored code that can be packed, and the verdict of the analysis itself.

use std::sync::LazyLock;

use crate::patterns::{Pattern, PatternError};

/// The extensions of authored files that may carry packed code.
pub const AUTHORED_OBFUSCATABLE_EXTS: [&str; 10] = [".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte"];

static GENERATED_PATH: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"(?:(?:^|/)(",
        r"\.yarn/(?:cache|releases|unplugged)/|",
        r"node_modules/|site-packages/|vendor/|third[_-]?party/|",
        r"dist/|build/|out/|coverage/|storybook-static/|\.output/|\.svelte-kit/|\.nuxt/|\.next/|",
        r"generated/|__generated__/|",
        r"package-lock\.json\n?\Z|npm-shrinkwrap\.json\n?\Z|yarn\.lock\n?\Z|pnpm-lock\.yaml\n?\Z|",
        r"composer\.lock\n?\Z|Cargo\.lock\n?\Z|poetry\.lock\n?\Z|Gemfile\.lock\n?\Z|go\.sum\n?\Z|bun\.lockb\n?\Z",
        r"))",
        r"|(?:",
        r"\.pnp\.[cm]?js\n?\Z|\.min\.(?:js|css|mjs|cjs)\n?\Z|\.map\n?\Z|\.bundle\.js\n?\Z|",
        r"\.generated\.|\.pb\.(?:js|ts)\n?\Z|\.graphql\.(?:js|ts)\n?\Z",
        r")",
    ))
});

/// Tell whether a path is vendored, minified or generated code, where packed code is expected.
/// Takes the path. Returns the answer, or why the path pattern does not compile.
pub fn is_generated_context(path: &str) -> Result<bool, PatternError> {
    GENERATED_PATH.as_ref().map(|pattern| pattern.is_match(path)).map_err(Clone::clone)
}

/// Analyses a file's text for packed code. Takes the text, its extension and whether only code
/// constructs count. Returns the reason the text is packed, or None.
pub type AnalyzeFile = Box<dyn Fn(&str, &str, bool) -> Option<String> + Send + Sync>;
