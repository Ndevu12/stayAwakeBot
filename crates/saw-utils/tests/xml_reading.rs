//! saw's XML reader against an independent one: every document in a corpus of hard cases, and many
//! changed copies of each, read to the same tree or refused alike.

use saw_utils::xml::{Document, NodeKind, XmlError};

const TASK: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author"><Exec><Command>C:\a b\c.exe</Command><Arguments>-x &amp; "y"</Arguments></Exec></Actions>
</Task>"#;

const PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\r\n<plist version=\"1.0\">\r\n<dict>\r\n\t<key>Label</key>\r\n\t<string>com.example.a&amp;b &#x41;&#13;\r</string>\r\n\t<key>ProgramArguments</key>\r\n\t<array><string><![CDATA[x\r\ny\rz]]></string><integer>12</integer><true/></array>\r\n</dict>\r\n</plist>\r\n";

const CORPUS: &[&str] = &[
    TASK,
    PLIST,
    "\u{FEFF}<?xml version='1.0' standalone='yes'?><a/>",
    "<?xml version=\"1.0\"?><!-- c --><?pi body?><a><!--x--><?t?>t<b/>u</a><!-- after -->",
    "<!DOCTYPE r [<!ENTITY e \"<b>x</b>tail\"><!ENTITY f '&e;&e;'>]><r>a&f;b&e;</r>",
    "<!DOCTYPE r [<!ENTITY e \"x\r\ny\"><!ENTITY q '&#60;b/&#62;'>]><r a='&e;&#9;z'>&e;&q;</r>",
    "<!DOCTYPE r [<!ENTITY e '<p>'>]><r>&e;</p></r>",
    "<!DOCTYPE r [<!ENTITY e '<a/></r>'>]><r>&e;<c/>",
    "<!DOCTYPE r [<!ENTITY e '</r>'>]><r>&e;",
    "<!DOCTYPE r [<!ENTITY a '&b;'><!ENTITY b '&a;'>]><r>&a;</r>",
    "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><r>&x;</r>",
    "<!DOCTYPE r [<!ENTITY % p 'v'><!ENTITY e 'w'><!ELEMENT r ANY><!ATTLIST r a CDATA '1'><!NOTATION n SYSTEM 'u'>]><r>&e;</r>",
    "<!DOCTYPE r SYSTEM \"r.dtd\"><r>&unknown;</r>",
    "<!DOCTYPE r [<!ENTITY e 'a'><!ENTITY e 'b'>]><r x=\"&e;\">&e;&gt;&lt;&apos;&quot;</r>",
    "<r xmlns='u' xmlns:p='v'><p:a p:x='1' x='2'><b xmlns=''/><c xmlns:p='w'><p:d/></c></p:a></r>",
    "<r xmlns:a='u' xmlns:b='u'><e a:x='1' b:x='2'/></r>",
    "<r xmlns:xml='http://www.w3.org/XML/1998/namespace' xml:lang='en'><xml:a/></r>",
    "<r xmlns:p='http://www.w3.org/2000/xmlns/'/>",
    "<r p:xmlns='u'><a/></r>",
    "<xmlns:r/>",
    "<r a='1' a='2'/>",
    "<r xmlns:p='&#x75;' ><p:a/></r>",
    "<r>a]]>b</r>",
    "<r><![CDATA[a]]b]]></r>",
    "<r>&#0;</r>",
    "<r>&#xD800;</r>",
    "<r>&#xFFFE;</r>",
    "<r>&amp</r>",
    "<r>\u{FFFF}</r>",
    "<r a='<'/>",
    "<r><!-- a--b --></r>",
    "<r><?xml version='1.0'?></r>",
    "<?XmL body?><r/>",
    "<r></s>",
    "<r>",
    "text",
    "",
    "<a/><b/>",
    "<r>x</r>trailing",
    "<r\ta = \"1\"\n/>",
    "<r a='1'b='2'/>",
    "<é:ü xmlns:é='u'>·</é:ü>",
    "<r>\r\n\r&#13;\r</r>",
    "<!DOCTYPE r [<!ENTITY e '&#13;\r\n'>]><r>&e;\r&#10;\r</r>",
    "<!DOCTYPE r [<!ENTITY e 'a&#38;b'>]><r t='&e;'>&e;</r>",
    "<!DOCTYPE r [<!ENTITY e '&#60;'>]><r t='&e;'/>",
    "<!DOCTYPE r [<!ENTITY e '<!--c-->x<?p?>'>]><r>&e;y</r>",
    "<!DOCTYPE r [ <!-- in --> <?p in?> ] ><r/>",
    "<!DOCTYPE r [<!ENTITY e 'x'>",
    "<!DOCTYPE r><!DOCTYPE r><r/>",
];

/// One node as both readers give it: kind, range, namespace, local name and text.
type Seen = (NodeKind, std::ops::Range<usize>, Option<String>, String, Option<String>);

/// What saw's reader gives: the tree in document order, or the refusal, an unknown entity with its
/// line and column.
fn read_by_saw(text: &str) -> Result<Vec<Seen>, Option<(String, (u32, u32))>> {
    match Document::parse(text) {
        Ok(document) => Ok(document
            .root()
            .descendants()
            .map(|node| (node.kind(), node.range(), node.namespace().map(str::to_string), node.local_name().to_string(), node.text().map(str::to_string)))
            .collect()),
        Err(XmlError::UnknownEntity { name, offset }) => Err(Some((name, line_and_column(text, offset)))),
        Err(XmlError::NotWellFormed(_)) => Err(None),
    }
}

/// What the independent reader gives, in the same form.
fn read_independently(text: &str) -> Result<Vec<Seen>, Option<(String, (u32, u32))>> {
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..roxmltree::ParsingOptions::default() };
    match roxmltree::Document::parse_with_options(text, options) {
        Ok(document) => Ok(document
            .root()
            .descendants()
            .map(|node| {
                let kind = match node.node_type() {
                    roxmltree::NodeType::Root => NodeKind::Root,
                    roxmltree::NodeType::Element => NodeKind::Element,
                    roxmltree::NodeType::Text => NodeKind::Text,
                    roxmltree::NodeType::Comment => NodeKind::Comment,
                    roxmltree::NodeType::PI => NodeKind::ProcessingInstruction,
                };
                let text = node.is_text().then(|| node.text().unwrap_or_default().to_string());
                (kind, node.range(), node.tag_name().namespace().map(str::to_string), node.tag_name().name().to_string(), text)
            })
            .collect()),
        Err(roxmltree::Error::UnknownEntityReference(name, at)) => Err(Some((name, (at.row, at.col)))),
        Err(_) => Err(None),
    }
}

fn line_and_column(text: &str, offset: usize) -> (u32, u32) {
    let before = &text[..offset];
    let line = 1 + before.matches('\n').count();
    let column = 1 + before.chars().rev().take_while(|&ch| ch != '\n').count();
    (line as u32, column as u32)
}

fn assert_read_alike(text: &str) {
    let by_saw = std::panic::catch_unwind(|| read_by_saw(text)).unwrap_or_else(|_| panic!("saw's reader panicked on {text:?}"));
    let Ok(independently) = std::panic::catch_unwind(|| read_independently(text)) else { return };
    assert_eq!(by_saw, independently, "the readers differ on {text:?}");
}

/// A small generator with a fixed seed: every run tries the same changes.
struct Changes(u64);

impl Changes {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }
}

const PIECES: &[&str] = &[
    "<", ">", "&", ";", "&amp;", "&e;", "&f;", "&#x41;", "&#13;", "&#60;", "\r", "\r\n", "\n", "]]>", "<!--", "-->", "--", "<?",
    "?>", "\"", "'", "=", " xmlns='u'", " xmlns:p='v'", "p:", ":", "/", "</a>", "<a>", "<a/>", "</r>", "<![CDATA[", "%", "\u{FFFE}",
    "\u{1}", " ", "é", "x", "<!ENTITY e 'v'>", "<!DOCTYPE r [", "]>", " a='1'", "SYSTEM", "\u{FEFF}",
];

/// Change a text once: insert a piece, drop a span or repeat a span, at character boundaries.
fn changed(text: &str, changes: &mut Changes) -> String {
    let bounds: Vec<usize> = text.char_indices().map(|(at, _)| at).chain([text.len()]).collect();
    let first = changes.next(bounds.len());
    let last = (first + changes.next(24)).min(bounds.len() - 1);
    let (at, to) = (bounds[first], bounds[last]);
    match changes.next(3) {
        0 => format!("{}{}{}", &text[..at], PIECES[changes.next(PIECES.len())], &text[at..]),
        1 => format!("{}{}", &text[..at], &text[to..]),
        _ => format!("{}{}{}", &text[..to], &text[at..to], &text[to..]),
    }
}

#[test]
fn every_document_in_the_corpus_reads_as_the_independent_reader_reads_it() {
    for text in CORPUS {
        assert_read_alike(text);
    }
}

#[test]
fn changed_documents_read_or_are_refused_as_the_independent_reader_does() {
    let mut changes = Changes(0x9E37_79B9_7F4A_7C15);
    for text in CORPUS {
        for _ in 0..400 {
            let mut copy = text.to_string();
            for _ in 0..=changes.next(3) {
                copy = changed(&copy, &mut changes);
            }
            assert_read_alike(&copy);
        }
    }
}

#[test]
fn a_reference_to_an_external_entity_is_refused_as_unknown() {
    let text = "<!DOCTYPE r [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><r>&x;</r>";
    let offset = text.find("&x;").unwrap();
    assert_eq!(Document::parse(text).err(), Some(XmlError::UnknownEntity { name: "x".to_string(), offset }));
}

#[test]
fn an_entity_that_refers_to_itself_is_refused() {
    let text = "<!DOCTYPE r [<!ENTITY a '&b;'><!ENTITY b '&a;'>]><r>&a;</r>";
    assert!(matches!(Document::parse(text), Err(XmlError::NotWellFormed(_))));
    let wide = "<!DOCTYPE r [<!ENTITY a 'xxxxxxxxxx'><!ENTITY b '&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;'><!ENTITY c '&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;'><!ENTITY d '&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;'>]><r>&d;</r>";
    assert!(matches!(Document::parse(wide), Err(XmlError::NotWellFormed(_))));
}

#[test]
fn internal_entities_are_expanded_into_the_text_and_the_tree() {
    let text = "<!DOCTYPE r [<!ENTITY cmd 'C:\\run.exe'><!ENTITY el '<Command>&cmd;</Command>'>]><r>&el;</r>";
    let document = Document::parse(text).unwrap();
    let command = document.root_element().children().find(|node| node.local_name() == "Command").unwrap();
    assert_eq!(command.children().next().and_then(|node| node.text()), Some("C:\\run.exe"));
}

/// Build a document whose text refers to a chain of entities nested a number deep.
fn nested_entities(depth: usize) -> String {
    let declarations: String = (1..=depth).map(|level| if level == depth { format!("<!ENTITY e{level} 'x'>") } else { format!("<!ENTITY e{level} '&e{};'>", level + 1) }).collect();
    format!("<!DOCTYPE r [{declarations}]><r>&e1;</r>")
}

#[test]
fn entities_nest_ten_deep_and_no_deeper() {
    let (deepest, too_deep) = (nested_entities(10), nested_entities(11));
    assert_read_alike(&deepest);
    assert_read_alike(&too_deep);
    assert!(Document::parse(&deepest).is_ok());
    assert!(matches!(Document::parse(&too_deep), Err(XmlError::NotWellFormed(_))));
}
