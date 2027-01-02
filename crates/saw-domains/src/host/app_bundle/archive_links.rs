//! Follows the links inside an application archive's index to the entries they name.

use saw_utils::data_value::Value;

/// How many links one lookup follows before it gives up.
const MAX_LINK_HOPS: usize = 8;
/// How much of its index one archive's links are followed through, in entries and bytes of link text.
const MAX_LINK_STEPS: usize = 10_000_000;

/// The links of one archive's index, followed within one shared bound.
pub struct ArchiveLinks<'a> {
    index: &'a Value,
    steps: usize,
}

impl<'a> ArchiveLinks<'a> {
    /// Start following the links of an index.
    pub fn of(index: &'a Value) -> ArchiveLinks<'a> {
        ArchiveLinks { index, steps: 0 }
    }

    /// Find the entry a link's value leads to inside the archive, through any links on the way: its
    /// name and the entry, or none when it leads nowhere there.
    pub fn target(&mut self, link: &Value) -> Option<(String, Value)> {
        let mut waiting = self.parts(link.as_text()?)?;
        let mut trail: Vec<(String, Value)> = vec![(String::new(), self.index.clone())];
        let mut hops = 0;
        while let Some(part) = waiting.pop() {
            self.spend(1)?;
            match part.as_str() {
                "" | "." => continue,
                ".." if trail.len() == 1 => return None,
                ".." => {
                    trail.pop();
                    continue;
                }
                _ => {}
            }
            let files = trail.last()?.1.get("files")?;
            self.spend(files.as_map()?.len())?;
            let entry = files.get(&part)?;
            let Some(next) = entry.get("link") else {
                trail.push((part, entry));
                continue;
            };
            hops += 1;
            if hops > MAX_LINK_HOPS {
                return None;
            }
            waiting.extend(self.parts(next.as_text()?)?);
            trail.truncate(1);
        }
        trail.pop()
    }

    /// Split a link's text into its names, the last first, or none past the bound.
    fn parts(&mut self, text: &str) -> Option<Vec<String>> {
        self.spend(text.len())?;
        Some(text.split('/').rev().map(str::to_string).collect())
    }

    fn spend(&mut self, steps: usize) -> Option<()> {
        self.steps = self.steps.checked_add(steps).filter(|spent| *spent <= MAX_LINK_STEPS)?;
        Some(())
    }
}
