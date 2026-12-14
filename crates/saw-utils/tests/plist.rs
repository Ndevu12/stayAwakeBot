//! XML property lists read into values as `plistlib` reads them.

use saw_utils::data_value::Value;
use saw_utils::plist::read_xml_plist;

fn plist(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n{body}\n</plist>\n"
    )
}

#[test]
fn a_launch_agent_reads_into_its_keys() {
    let read = read_xml_plist(&plist(
        "<dict><key>Label</key><string>com.example</string><key>ProgramArguments</key><array><string>/bin/sh</string></array><key>RunAtLoad</key><true/></dict>",
    ))
    .unwrap();
    assert_eq!(read.get("Label"), Some(Value::Text("com.example".into())));
    assert_eq!(read.get("RunAtLoad"), Some(Value::Bool(true)));
    assert_eq!(read.repr_text(), "{'Label': 'com.example', 'ProgramArguments': ['/bin/sh'], 'RunAtLoad': True}");
}

#[test]
fn numbers_data_and_dates_take_their_own_types() {
    let read = read_xml_plist(&plist(
        "<array><integer>0x1F</integer><real>1.5</real><data>aGVsbG8=</data><date>2024-02-29T10:20:30Z</date></array>",
    ))
    .unwrap();
    assert_eq!(read.repr_text(), "[31, 1.5, b'hello', datetime.datetime(2024, 2, 29, 10, 20, 30)]");
}

#[test]
fn a_later_key_replaces_an_earlier_one_in_its_place() {
    let read = read_xml_plist(&plist("<dict><key>a</key><string>1</string><key>b</key><string>2</string><key>a</key><string>3</string></dict>")).unwrap();
    assert_eq!(read.repr_text(), "{'a': '3', 'b': '2'}");
}

#[test]
fn malformed_lists_and_entity_declarations_are_refused() {
    for body in ["<dict><key>k</key></dict>", "<dict><string>x</string></dict>", "<array><key>k</key></array>", "<array><date>2023-02-29T00:00:00Z</date></array>"] {
        assert!(read_xml_plist(&plist(body)).is_err(), "{body}");
    }
    assert!(read_xml_plist("<!DOCTYPE plist [<!ENTITY e \"x\">]><plist><string>&e;</string></plist>").is_err());
    assert!(read_xml_plist("<plist><dict>").is_err());
}
