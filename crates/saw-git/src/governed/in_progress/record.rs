//! Writes what identifies a stop as recorded values, and reads it back.

use saw_utils::data_value::Value;

use super::Stopped;

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn texts(values: &[&str]) -> Value {
    Value::list(values.iter().map(|value| text(value)).collect())
}

fn read_texts(value: &Value) -> Option<Vec<String>> {
    value.as_list()?.iter().map(|item| item.as_text().map(String::from)).collect()
}

impl Stopped {
    /// Write what identifies this stop as recorded values.
    pub fn record(&self) -> Value {
        let pairs = vec![
            ("operation", text(&self.operation)),
            ("incoming", text(&self.incoming)),
            ("landed", text(&self.landed)),
            ("head", text(&self.head)),
            ("stages", Value::list(self.stages.iter().map(|(path, mode, oid, stage)| texts(&[path, mode, oid, stage])).collect())),
            ("file_digests", Value::list(self.file_digests.iter().map(|(place, digest)| texts(&[place, digest])).collect())),
            ("picks", Value::list(self.picks.iter().map(|pick| text(pick)).collect())),
        ];
        Value::map(pairs.into_iter().map(|(key, value)| (text(key), value)).collect())
    }

    /// Read a stop back from what `record` wrote, None for anything else.
    pub fn from_record(record: &Value) -> Option<Stopped> {
        let field = |key: &str| record.get(key)?.as_text().map(String::from);
        let rows = |key: &str| -> Option<Vec<Vec<String>>> { record.get(key)?.as_list()?.iter().map(|row| read_texts(&row)).collect() };
        let stages = rows("stages")?.into_iter().map(|row| match row.as_slice() {
            [path, mode, oid, stage] => Some((path.clone(), mode.clone(), oid.clone(), stage.clone())),
            _ => None,
        }).collect::<Option<_>>()?;
        let file_digests = rows("file_digests")?.into_iter().map(|row| match row.as_slice() {
            [place, digest] => Some((place.clone(), digest.clone())),
            _ => None,
        }).collect::<Option<_>>()?;
        Some(Stopped {
            operation: field("operation")?,
            incoming: field("incoming")?,
            landed: field("landed")?,
            head: field("head")?,
            stages,
            file_digests,
            picks: read_texts(&record.get("picks")?)?,
            files: Default::default(),
        })
    }
}
