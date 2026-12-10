use saw_utils::numbers::{NumberReadingError, UnboundedInt, float_from_text, int_from_text};
use saw_utils::encodings::utf8::decode_error_text;

#[test]
fn ints_read_as_main_reads_them() {
    let read = |text: &str, base: u32| int_from_text(text, base).map(|number| number.decimal_text());
    assert_eq!(read(" -1_000 ", 10), Ok("-1000".to_string()));
    assert_eq!(read("0x_1f", 16), Ok("31".to_string()));
    assert_eq!(read("0o17", 8), Ok("15".to_string()));
    assert_eq!(read("99999999999999999999999", 10), Ok("99999999999999999999999".to_string()));
    assert_eq!(read("ff", 16), Ok("255".to_string()));
    assert_eq!(read("\u{3000}\u{661}\u{662}\u{2003}", 10), Ok("12".to_string()));
    for refused in ["", "1__0", "_1", "1_", "\x1c8", "0x", "12a", "+-1"] {
        assert_eq!(int_from_text(refused, 10), Err(NumberReadingError::InvalidInt { base: 10 }), "{refused:?}");
    }
    let long = "1".repeat(4301);
    assert_eq!(int_from_text(&long, 10), Err(NumberReadingError::TooManyDigits { digits: 4301 }));
    assert!(int_from_text(&"f".repeat(5000), 16).is_ok());
    assert_eq!(
        NumberReadingError::InvalidInt { base: 8 }.message("x"),
        "invalid literal for int() with base 8: 'x'"
    );
}

#[test]
fn floats_read_as_main_reads_them() {
    assert_eq!(float_from_text(" 1_0.5e+1\n"), Ok(105.0));
    assert_eq!(float_from_text("-Infinity"), Ok(f64::NEG_INFINITY));
    assert!(float_from_text("nan").is_ok_and(f64::is_nan));
    assert_eq!(float_from_text("1."), Ok(1.0));
    assert_eq!(float_from_text("\u{661}.\u{665}"), Ok(1.5));
    for refused in ["", "1e", ".", "1_.5", "0x10", ".inf", "1 2"] {
        assert_eq!(float_from_text(refused), Err(NumberReadingError::InvalidFloat), "{refused:?}");
    }
}

#[test]
fn unbounded_ints_convert_and_add_exactly() {
    let big = int_from_text("123456789012345678901234567890", 10).unwrap_or_default();
    assert_eq!(big.plus(&UnboundedInt::from_i64(-1)).decimal_text(), "123456789012345678901234567889");
    assert_eq!(UnboundedInt::from_whole_float(1e20).map(|number| number.decimal_text()), Some("100000000000000000000".to_string()));
    assert_eq!(UnboundedInt::from_whole_float(1.0), Some(UnboundedInt::from_i64(1)));
    assert_eq!(UnboundedInt::from_whole_float(-0.0), Some(UnboundedInt::from_i64(0)));
    assert_eq!(UnboundedInt::from_i64(i64::MIN).to_i64(), Some(i64::MIN));
    assert_eq!(int_from_text("9007199254740993", 10).ok().and_then(|number| number.to_f64()), Some(9007199254740992.0));
    assert_eq!(int_from_text(&format!("1{}", "0".repeat(400)), 10).ok().and_then(|number| number.to_f64()), None);
}

#[test]
fn bad_utf8_is_named_as_main_names_it() {
    assert_eq!(decode_error_text(b"ok"), None);
    assert_eq!(decode_error_text(b"a\xff").as_deref(), Some("'utf-8' codec can't decode byte 0xff in position 1: invalid start byte"));
    assert_eq!(decode_error_text(b"\xe2\x82").as_deref(), Some("'utf-8' codec can't decode bytes in position 0-1: unexpected end of data"));
    assert_eq!(decode_error_text(b"\xe2\x82A").as_deref(), Some("'utf-8' codec can't decode bytes in position 0-1: invalid continuation byte"));
    assert_eq!(decode_error_text(b"\xed\xa0\x80").as_deref(), Some("'utf-8' codec can't decode byte 0xed in position 0: invalid continuation byte"));
}

#[test]
fn a_decimal_shift_and_an_exponent_of_any_length_combine_before_rounding() {
    let zeros = "0".repeat(655_359);
    assert_eq!(float_from_text(&format!("0.{zeros}1e655360")), Ok(1.0));
    assert_eq!(float_from_text(&format!("1{zeros}0e-655360")), Ok(1.0));
    assert!(float_from_text(&format!("-0.{zeros}e655360")).is_ok_and(|zero| zero == 0.0 && zero.is_sign_negative()));
    assert_eq!(float_from_text("1e-655360"), Ok(0.0));
    assert!(float_from_text("-1e-655360").is_ok_and(|zero| zero == 0.0 && zero.is_sign_negative()));
    assert_eq!(float_from_text("1e655360"), Ok(f64::INFINITY));
    assert_eq!(float_from_text("-1e99999999999999999999999"), Ok(f64::NEG_INFINITY));
    assert_eq!(float_from_text(&format!("9007199254740993{}1e-1001", "0".repeat(1000))), Ok(9_007_199_254_740_994.0));
    assert_eq!(float_from_text("9007199254740993"), Ok(9_007_199_254_740_992.0));
    assert_eq!(float_from_text(&format!("0.{}17976931348623157e70309", "0".repeat(70_000))), Ok(f64::MAX));
}

#[test]
fn ints_order_by_sign_then_magnitude() {
    let int = |text: &str| int_from_text(text, 10).expect("an int");
    let ordered = ["-99999999999999999999999", "-12", "-1", "0", "1", "12", "99999999999999999999999"];
    for pair in ordered.windows(2) {
        assert!(int(pair[0]) < int(pair[1]), "{} < {}", pair[0], pair[1]);
    }
    assert_eq!(int("007").cmp(&int("7")), std::cmp::Ordering::Equal);
    assert_eq!(int("-0").cmp(&UnboundedInt::from_i64(0)), std::cmp::Ordering::Equal);
}
