//! Tests for the JSON writer.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::*;

#[test]
fn floats_are_written_as_main_json_writes_them() {
    for (value, written) in [
        (0.1, "0.1"), (1.0, "1.0"), (-2.5, "-2.5"), (100.0, "100.0"), (1e15, "1000000000000000.0"),
        (1e16, "1e+16"), (1.5e300, "1.5e+300"), (0.0001, "0.0001"), (0.00001, "1e-05"),
        (1.25e-7, "1.25e-07"), (123456.789, "123456.789"), (0.0, "0.0"), (-0.0, "-0.0"),
        (f64::INFINITY, "Infinity"), (f64::NAN, "NaN"),
    ] {
        assert_eq!(json_float_text(value), written, "{value:e}");
    }
}

#[test]
fn text_holding_a_lone_surrogate_is_written_as_main_json_writes_it() {
    let text = SurrogateText::CodePoints(vec![0x61, 0xdcff, 0xe9, 0x22, 0x62]);
    assert_eq!(to_string(&text, Style::LINE).unwrap(), r#""a\udcff\u00e9\"b""#);
    assert_eq!(to_string(&text, Style::LINE_KEEPING_NON_ASCII).unwrap(), r#""a\udcffé\"b""#);
    assert_eq!(serde_json::to_string(&text).unwrap(), r#""a\udcffé\"b""#);
    let controls = SurrogateText::CodePoints(vec![0xdcff, 0x7f, 0x0a, 0x09, 0x01]);
    assert_eq!(to_string(&controls, Style::LINE).unwrap(), r#""\udcff\u007f\n\t\u0001""#);
    assert_eq!(to_string(&vec![text], Style::INDENTED).unwrap(), format!("[\n  {}\n]", r#""a\udcff\u00e9\"b""#));
}

#[test]
fn text_without_a_lone_surrogate_is_written_as_any_string() {
    for text in [SurrogateText::Text("aéb".to_string()), SurrogateText::CodePoints(vec![0x61, 0xe9, 0x62])] {
        assert_eq!(to_string(&text, Style::LINE).unwrap(), to_string("aéb", Style::LINE).unwrap());
    }
}


#[test]
fn a_value_holding_a_lone_surrogate_is_written_as_python_writes_it() {
    use saw_utils::data_value::Value;
    let value = Value::TextWithSurrogates(vec![0x61, 0xdcff].into());
    // Python: json.dumps("a" + chr(0xdcff)) and json.dumps(..., ensure_ascii=False) both write the escape.
    assert_eq!(to_string(&value, Style::LINE).unwrap(), "\"a\\udcff\"");
    assert_eq!(to_string(&value, Style::LINE_KEEPING_NON_ASCII).unwrap(), "\"a\\udcff\"");
}
