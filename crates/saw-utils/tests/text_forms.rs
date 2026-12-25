//! Tests for the text forms: Python's `repr` of a string, of bytes and of a float.

use saw_utils::text_forms::{float_text, quoted_bytes, quoted_code_points, quoted_text};

#[test]
fn text_is_quoted_as_repr_quotes_it() {
    for (text, written) in [
        ("plain", "'plain'"),
        ("it's", "\u{22}it's\u{22}"),
        ("say \u{22}hi\u{22}", "'say \u{22}hi\u{22}'"),
        ("both ' and \u{22}", "'both \u{5c}' and \u{22}'"),
        ("tab\u{9}here", "'tab\u{5c}there'"),
        ("\u{0}\u{1f}\u{7f}", "'\u{5c}x00\u{5c}x1f\u{5c}x7f'"),
        ("\u{80}\u{a0}\u{ad}\u{ff}", "'\u{5c}x80\u{5c}xa0\u{5c}xad\u{ff}'"),
        ("caf\u{e9}", "'caf\u{e9}'"),
        ("\u{200b}\u{2028}\u{2029}\u{a0}", "'\u{5c}u200b\u{5c}u2028\u{5c}u2029\u{5c}xa0'"),
        ("\u{e000}\u{ffff}\u{fffe}", "'\u{5c}ue000\u{5c}uffff\u{5c}ufffe'"),
        ("\u{301}\u{915}\u{93f}", "'\u{301}\u{915}\u{93f}'"),
        ("\u{4e2d}\u{6587}", "'\u{4e2d}\u{6587}'"),
        ("\u{1f600}", "'\u{1f600}'"),
        ("\u{e0001}\u{10ffff}", "'\u{5c}U000e0001\u{5c}U0010ffff'"),
        ("\u{5c}back\u{5c}slash", "'\u{5c}\u{5c}back\u{5c}\u{5c}slash'"),
        ("\u{d}\u{a}", "'\u{5c}r\u{5c}n'"),
    ] {
        assert_eq!(quoted_text(text), written, "{text:?}");
    }
}

#[test]
fn lone_surrogates_are_escaped_as_repr_escapes_them() {
    assert_eq!(quoted_code_points(&[0xd800]), "'\u{5c}ud800'");
    assert_eq!(quoted_code_points(&[0x61, 0xdc00, 0x62]), "'a\u{5c}udc00b'");
    assert_eq!(quoted_code_points(&[0xdbff, 0xdfff]), "'\u{5c}udbff\u{5c}udfff'");
}

#[test]
fn bytes_are_quoted_as_repr_quotes_them() {
    assert_eq!(quoted_bytes(b"plain"), "b'plain'");
    assert_eq!(quoted_bytes(b"it's"), "b\u{22}it's\u{22}");
    assert_eq!(quoted_bytes(b"\x00\x7f\x80\xff"), "b'\u{5c}x00\u{5c}x7f\u{5c}x80\u{5c}xff'");
    assert_eq!(quoted_bytes(b"both ' and \x22"), "b'both \u{5c}' and \u{22}'");
    assert_eq!(quoted_bytes(b"\x09\x0a\x0d\x5c"), "b'\u{5c}t\u{5c}n\u{5c}r\u{5c}\u{5c}'");
}

#[test]
fn floats_are_written_as_repr_writes_them() {
    for (value, written) in [
        (0.1, "0.1"),
        (1.0, "1.0"),
        (-2.5, "-2.5"),
        (1e15, "1000000000000000.0"),
        (1e16, "1e+16"),
        (1.5e300, "1.5e+300"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
        (1.25e-7, "1.25e-07"),
        (123456.789, "123456.789"),
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (5e-324, "5e-324"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (-1e-5, "-1e-05"),
        (f64::INFINITY, "inf"),
        (f64::NEG_INFINITY, "-inf"),
        (f64::NAN, "nan"),
    ] {
        assert_eq!(float_text(value), written, "{value:e}");
    }
}
