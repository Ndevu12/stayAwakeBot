//! The patterns of code that runs code: the sinks, the reflective and obfuscated forms, the decode
//! primitives and the command runners, each written as main writes it.

use std::sync::LazyLock;

use saw_utils::patterns::Pattern;

use crate::taint::text_places::Compiled;

/// An array literal of eight or more small numbers.
pub(super) static NUM_ARRAY: Compiled = LazyLock::new(|| Pattern::new(r#"\[\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*(?:,\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*){7,}\]"#));
/// A call that turns character codes into text.
pub(super) static CHARCODE_CONSUMER: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"fromCharCode|fromCodePoint"#));
/// A construct that runs code, or decodes it to be run.
pub(super) static EXEC_SINK: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"(?<![\w$])eval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*[\"']|\batob\s*\(|String\s*[.\[]\s*[\"']?fromCharCode|global\s*\[\s*['\"]!['\"]\s*\]\s*=|\brunInThisContext\s*\(|\brunInNewContext\s*\(|\bvm\s*\.\s*runInContext\s*\(|\brequire\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*[\"']vm[\"']\s*\)\s*(?:\?\s*)?\.\s*runInContext\s*\(|\bReflect\s*\.\s*(?:apply|construct)\s*\(\s*(?:eval|Function)\b"#));
/// The constructs that run code, without the decode primitives.
pub(super) static EXEC_SINK_NO_DECODE: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"(?<![\w$])eval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*[\"']|global\s*\[\s*['\"]!['\"]\s*\]\s*=|\brunInThisContext\s*\(|\brunInNewContext\s*\(|\bvm\s*\.\s*runInContext\s*\(|\brequire\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*[\"']vm[\"']\s*\)\s*(?:\?\s*)?\.\s*runInContext\s*\(|\bReflect\s*\.\s*(?:apply|construct)\s*\(\s*(?:eval|Function)\b"#));
/// A decode primitive: `atob` or `String.fromCharCode`.
pub(super) static DECODE_PRIMITIVE: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"\batob\s*\(|String\s*[.\[]\s*[\"']?fromCharCode"#));
/// A computed reach for a global that runs code, a double constructor, or a timer given code.
pub(super) static REFLECTIVE_EXEC: Compiled = LazyLock::new(|| Pattern::new(r#"\[\s*[\"'](?:eval|Function)[\"']\s*\]\s*\(|(?:\.\s*constructor\b|\[\s*[\"']constructor[\"']\s*\])\s*(?:\.\s*constructor\b|\[\s*[\"']constructor[\"']\s*\])\s*\(|(?<![.\w$])set(?:Timeout|Interval)\s*\(\s*[\"'\x60]"#));
/// A call through a computed `constructor` key.
pub(super) static CONSTRUCTOR_EXEC: Compiled = LazyLock::new(|| Pattern::new(r#"\[\s*[\"']constructor[\"']\s*\]\s*\("#));
/// The `new` that makes a computed constructor call a clone.
pub(super) static NEW_CLONE_PREFIX: Compiled = LazyLock::new(|| Pattern::new(r#"\bnew\s+[\w$.)\]]*\s*$"#));
/// Two strings in the same quotes joined by `+`.
pub(super) static STR_CONCAT_FOLD: Compiled = LazyLock::new(|| Pattern::new(r#"(['\"])([^'\"\\\n]{0,64})\1\s*\+\s*\1([^'\"\\\n]{0,64})\1"#));
/// An indirect call of `eval` or `Function` through a comma.
pub(super) static INDIRECT_EVAL: Compiled = LazyLock::new(|| Pattern::new(r#"\(\s*(?:0|1|void\s+0|null|undefined|!0|!1)\s*,\s*(?:eval|Function)\s*\)\s*\("#));
/// A name bound to `eval` or `Function`, directly or by destructuring the global object.
pub(super) static BIND_EVAL_FN: Compiled = LazyLock::new(|| Pattern::new(r#"(?:const|let|var)\s+([A-Za-z_$][\w$]{0,64})\s*=\s*(?:(?:(?:globalThis)\s*\.\s*)?(?:eval|Function)\b(?!\s*\.\s*(?:prototype\s*\.\s*)?(?:call|apply|bind)\s*\.\s*bind\b)|(?:globalThis)\s*\[\s*[\"'](?:eval|Function)[\"']\s*\])|(?:const|let|var)\s*\{[^{}\n]{0,120}?(?<![\w$])(?:eval|Function)\s*:\s*([A-Za-z_$][\w$]{0,64})[^{}\n]{0,120}?\}\s*=\s*(?:globalThis)\b(?!\s*[.\[])"#));
/// A name bound to the string `eval`, `Function` or `constructor`.
pub(super) static BIND_DANGEROUS_KEY: Compiled = LazyLock::new(|| Pattern::new(r#"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[\"'](?:eval|Function|constructor)[\"']"#));
/// The end of a binding statement.
pub(super) static BARE_BINDING_END: Compiled = LazyLock::new(|| Pattern::new(r#"[ \t]*(?:;|$|\r?\n(?!\s*[.\[]))"#));
/// The name inside a sink match that must stand as a whole identifier.
pub(super) static SINK_NAME: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"eval|Function|atob|runInThisContext|runInNewContext|vm|require|Reflect|node:child_process|child_process|execFileSync|spawnSync|execSync|execFile|shelljs|spawn|fork|exec"#));
/// A child-process runner call or module.
pub(super) static COMMAND_RUNNER: Compiled = LazyLock::new(|| Pattern::new(r#"\b(?:exec|execFile|execFileSync|execSync|fork|spawn|spawnSync)\s*\(|\b(?:child_process|node:child_process|shelljs)\b"#));
/// A regular expression a call of `exec` is made on.
pub(super) static REGEXP_RECEIVER: Compiled = LazyLock::new(|| Pattern::new(r#"(?:/[^/\n]{1,200}/[gimsuyd]{0,7}|\bRegExp\s*\([^)\n]{0,200}\))\s*\.\s*$"#));
/// A runner match that is a bare `exec(`.
pub(super) static BARE_EXEC_CALL: Compiled = LazyLock::new(|| Pattern::new(r#"^exec\s*\($"#));
/// A value that is a regular expression.
pub(super) static ASSIGNED_A_REGEXP: Compiled = LazyLock::new(|| Pattern::new(r#"(?:/(?![/*])|new\s{1,8}RegExp\b|RegExp\s{0,8}\()"#));
/// A `require` or `import` call.
pub(super) static LOADS_A_MODULE: Compiled = LazyLock::new(|| Pattern::new(r#"(?:await\s{1,8})?(?:require|import)\s{0,8}\(\s{0,8}"#));
/// A module named by a plain string.
pub(super) static LITERAL_SPECIFIER: Compiled = LazyLock::new(|| Pattern::new(r#"(['\"])([^'\"\n]{0,200})\1\s{0,8}\)"#));
/// A value that is another name, possibly through properties.
pub(super) static BARE_ALIAS: Compiled = LazyLock::new(|| Pattern::new(r#"^(?:[A-Za-z_$][\w$]{0,64}\s{0,8}\.\s{0,8}){0,8}([A-Za-z_$][\w$]{0,64})\s{0,8}(?:,|$)"#));

/// Before a name: not part of a declaration of it.
pub(super) const NOT_A_DECLARATION: &str = r#"(?<![\w$.#])(?<!function\s)"#;
/// After a call: not the parameter list of a method body.
pub(super) const NOT_A_METHOD_BODY: &str = r#"(?![^()\n]{0,200}\)\s*\{)"#;
