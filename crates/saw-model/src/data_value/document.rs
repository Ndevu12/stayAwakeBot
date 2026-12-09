//! The collections of one loaded document, held in one place and named by their position: an
//! alias or a collection that holds itself forms no ownership cycle, and the whole document is
//! freed when its last value is dropped.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::Value;
use super::shared::Shared;

thread_local! {
    static DOCUMENTS_IN_MEMORY: Cell<usize> = const { Cell::new(0) };
}

/// A value in a document's keeping: a collection of the same document named by its position.
#[derive(Debug)]
pub enum Slot {
    Plain(Value),
    List(usize),
    Set(usize),
    Map(usize),
    Pair(Box<(Slot, Slot)>),
}

/// The collections of one document.
#[derive(Debug, Default)]
pub struct Document {
    sequences: RefCell<Vec<Vec<Slot>>>,
    mappings: RefCell<Vec<Vec<(Slot, Slot)>>>,
}

/// Count the loaded documents this thread still holds in memory. Returns the count.
pub fn documents_in_memory() -> usize {
    DOCUMENTS_IN_MEMORY.with(Cell::get)
}

impl Document {
    /// Start a document with no collections. Returns it.
    pub fn new() -> Rc<Document> {
        DOCUMENTS_IN_MEMORY.with(|count| count.set(count.get() + 1));
        Rc::new(Document::default())
    }

    /// Add an empty list of items, filled later. Returns its position.
    pub fn new_sequence(&self) -> usize {
        let mut sequences = self.sequences.borrow_mut();
        sequences.push(Vec::new());
        sequences.len() - 1
    }

    /// Add an empty list of entries, filled later. Returns its position.
    pub fn new_mapping(&self) -> usize {
        let mut mappings = self.mappings.borrow_mut();
        mappings.push(Vec::new());
        mappings.len() - 1
    }

    /// Fill a list of items. Takes the document, the list's position and its items.
    pub fn fill_sequence(document: &Rc<Document>, position: usize, items: &[Value]) {
        let slots = items.iter().map(|item| slot_of(document, item)).collect();
        document.sequences.borrow_mut()[position] = slots;
    }

    /// Fill a list of entries. Takes the document, the list's position and its entries.
    pub fn fill_mapping(document: &Rc<Document>, position: usize, entries: &[(Value, Value)]) {
        let slots = entries.iter().map(|(key, value)| (slot_of(document, key), slot_of(document, value))).collect();
        document.mappings.borrow_mut()[position] = slots;
    }

    /// Count the items of a list. Takes its position. Returns the count.
    pub fn sequence_length(&self, position: usize) -> usize {
        self.sequences.borrow()[position].len()
    }

    /// Count the entries of a list of entries. Takes its position. Returns the count.
    pub fn mapping_length(&self, position: usize) -> usize {
        self.mappings.borrow()[position].len()
    }

    /// Read an item of a list. Takes the document, the list's position and the item's. Returns the item.
    pub fn sequence_item(document: &Rc<Document>, position: usize, index: usize) -> Option<Value> {
        document.sequences.borrow()[position].get(index).map(|slot| value_of(document, slot))
    }

    /// Read an entry of a list of entries. Takes the document, the list's position and the entry's.
    /// Returns the entry.
    pub fn mapping_entry(document: &Rc<Document>, position: usize, index: usize) -> Option<(Value, Value)> {
        document.mappings.borrow()[position].get(index).map(|(key, value)| (value_of(document, key), value_of(document, value)))
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        DOCUMENTS_IN_MEMORY.with(|count| count.set(count.get().saturating_sub(1)));
    }
}

/// Store a value in a document, a collection of the same document by its position. Takes the
/// document and the value. Returns the slot.
fn slot_of(document: &Rc<Document>, value: &Value) -> Slot {
    let position = |shared_document: Option<(&Rc<Document>, usize)>| shared_document.filter(|(held, _)| Rc::ptr_eq(held, document)).map(|(_, at)| at);
    match value {
        Value::List(items) => position(items.document()).map_or_else(|| Slot::Plain(value.clone()), Slot::List),
        Value::Set(items) => position(items.document()).map_or_else(|| Slot::Plain(value.clone()), Slot::Set),
        Value::Map(entries) => position(entries.document()).map_or_else(|| Slot::Plain(value.clone()), Slot::Map),
        Value::Pair(pair) => Slot::Pair(Box::new((slot_of(document, &pair.0), slot_of(document, &pair.1)))),
        other => Slot::Plain(other.clone()),
    }
}

/// Read a stored value. Takes the document and the slot. Returns the value.
fn value_of(document: &Rc<Document>, slot: &Slot) -> Value {
    match slot {
        Slot::Plain(value) => value.clone(),
        Slot::List(position) => Value::List(Shared::in_document(document, *position)),
        Slot::Set(position) => Value::Set(Shared::in_document(document, *position)),
        Slot::Map(position) => Value::Map(Shared::in_document(document, *position)),
        Slot::Pair(pair) => Value::Pair(Rc::new((value_of(document, &pair.0), value_of(document, &pair.1)))),
    }
}
