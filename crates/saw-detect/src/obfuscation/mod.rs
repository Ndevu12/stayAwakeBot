//! What the matchers ask of the obfuscation analysis: where packed code is expected, which files
//! are authored code that can be packed, and the verdict of the analysis itself.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

/// The extensions of authored files that may carry packed code.
pub const AUTHORED_OBFUSCATABLE_EXTS: [&str; 10] = [".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".vue", ".svelte"];

static GENERATED_PATH: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"(?:(?:^|/)(",
        r"\.yarn/(?:cache|releases|unplugged)/|",
        r"node_modules/|site-packages/|vendor/|third[_-]?party/|",
        r"dist/|build/|out/|coverage/|storybook-static/|\.output/|\.svelte-kit/|\.nuxt/|\.next/|",
        r"generated/|__generated__/|",
        r"package-lock\.json$|npm-shrinkwrap\.json$|yarn\.lock$|pnpm-lock\.yaml$|",
        r"composer\.lock$|Cargo\.lock$|poetry\.lock$|Gemfile\.lock$|go\.sum$|bun\.lockb$",
        r"))",
        r"|(?:",
        r"\.pnp\.[cm]?js$|\.min\.(?:js|css|mjs|cjs)$|\.map$|\.bundle\.js$|",
        r"\.generated\.|\.pb\.(?:js|ts)$|\.graphql\.(?:js|ts)$",
        r")",
    ))
});

/// Tell whether a path is vendored, minified or generated code, where packed code is expected.
/// Takes the path. Returns the answer, or why the path pattern does not compile or its search
/// stopped.
pub fn is_generated_context(path: &str) -> Result<bool, PatternError> {
    GENERATED_PATH.as_ref().map_err(Clone::clone)?.is_match(path)
}

/// Analyses a file's text for packed code. Takes the text, its extension and whether only code
/// constructs count. Returns the reason the text is packed, or None.
pub type AnalyzeFile = Box<dyn Fn(&str, &str, bool) -> Option<String> + Send + Sync>;

/// Analyses the text a change added for packed code. Takes the added text and the file's text
/// before the change. Returns the reason the added text is packed, or None.
pub type AnalyzeDelta = Box<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;
