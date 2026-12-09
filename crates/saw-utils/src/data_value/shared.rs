//! The items of a list, mapping or set: held by the value itself, or by the document it was
//! loaded from, where every alias of it names the same items.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use super::Value;
use super::document::Document;

thread_local! {
    static COMPARING: RefCell<Vec<((usize, usize), (usize, usize))>> = const { RefCell::new(Vec::new()) };
    static WRITING: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    static RELEASING: RefCell<Option<Vec<Value>>> = const { RefCell::new(None) };
}

/// What a collection holds: items of a list or set, or entries of a mapping.
pub trait Element: Clone + Sized {
    /// Tell the lists of items and the lists of entries apart.
    const KIND: usize;

    /// Count a document's list. Takes the document and the list's position. Returns the count.
    fn count(document: &Document, position: usize) -> usize;

    /// Read an element of a document's list. Takes the document, the list's position and the
    /// element's. Returns the element.
    fn read(document: &Rc<Document>, position: usize, index: usize) -> Option<Self>;

    /// Hand over the values an element holds. Takes the element and where to put them.
    fn into_values(self, values: &mut Vec<Value>);
}

impl Element for Value {
    const KIND: usize = 0;

    fn count(document: &Document, position: usize) -> usize {
        document.sequence_length(position)
    }

    fn read(document: &Rc<Document>, position: usize, index: usize) -> Option<Self> {
        Document::sequence_item(document, position, index)
    }

    fn into_values(self, values: &mut Vec<Value>) {
        values.push(self);
    }
}

impl Element for (Value, Value) {
    const KIND: usize = 1;

    fn count(document: &Document, position: usize) -> usize {
        document.mapping_length(position)
    }

    fn read(document: &Rc<Document>, position: usize, index: usize) -> Option<Self> {
        Document::mapping_entry(document, position, index)
    }

    fn into_values(self, values: &mut Vec<Value>) {
        values.push(self.0);
        values.push(self.1);
    }
}

/// The items of a collection.
pub enum Shared<E: Element> {
    Own(Rc<Vec<E>>),
    InDocument(Rc<Document>, usize),
}

impl<E: Element> Shared<E> {
    /// Hold items. Takes them. Returns the shared items.
    pub fn filled(items: Vec<E>) -> Shared<E> {
        Shared::Own(Rc::new(items))
    }

    /// Name a collection of a document. Takes the document and the collection's position.
    /// Returns the shared items.
    pub fn in_document(document: &Rc<Document>, position: usize) -> Shared<E> {
        Shared::InDocument(Rc::clone(document), position)
    }

    /// Return the document holding the items and their position in it. Returns them, or None for
    /// items held by the value.
    pub fn document(&self) -> Option<(&Rc<Document>, usize)> {
        match self {
            Shared::Own(_) => None,
            Shared::InDocument(document, position) => Some((document, *position)),
        }
    }

    /// Count the items. Returns the count.
    pub fn len(&self) -> usize {
        match self {
            Shared::Own(items) => items.len(),
            Shared::InDocument(document, position) => E::count(document, *position),
        }
    }

    /// Tell whether there are no items. Returns the answer.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return an item. Takes its position. Returns the item, or None past the end.
    pub fn get(&self, index: usize) -> Option<E> {
        match self {
            Shared::Own(items) => items.get(index).cloned(),
            Shared::InDocument(document, position) => E::read(document, *position, index),
        }
    }

    /// Walk the items in order. Returns them one by one.
    pub fn iter(&self) -> impl Iterator<Item = E> + '_ {
        (0..self.len()).map_while(|index| self.get(index))
    }

    /// Name the items, the same name for every alias of them. Returns the name.
    pub fn identity(&self) -> (usize, usize) {
        match self {
            Shared::Own(items) => (Rc::as_ptr(items) as usize, usize::MAX),
            Shared::InDocument(document, position) => (Rc::as_ptr(document) as usize, position * 2 + E::KIND),
        }
    }
}

impl<E: Element> Shared<E> {
    /// Take the items out when this is their last owner. Takes where to put the values they hold.
    fn take_values(&mut self, values: &mut Vec<Value>) {
        let Shared::Own(items) = self else { return };
        if Rc::strong_count(items) != 1 {
            return;
        }
        let taken = match Rc::get_mut(items) {
            Some(items) => std::mem::take(items),
            None => Rc::into_inner(std::mem::take(items)).unwrap_or_default(),
        };
        for item in taken {
            item.into_values(values);
        }
    }
}

impl<E: Element> Drop for Shared<E> {
    fn drop(&mut self) {
        let mut values = Vec::new();
        self.take_values(&mut values);
        if !values.is_empty() {
            release(values);
        }
    }
}

/// Drop values one at a time from one queue: the items of a value join the queue and are dropped
/// after it, at any depth of nesting. Takes the values.
fn release(values: Vec<Value>) {
    let started = RELEASING.try_with(move |queue| {
        let mut queue = queue.borrow_mut();
        match queue.as_mut() {
            Some(waiting) => {
                waiting.extend(values);
                false
            }
            None => {
                *queue = Some(values);
                true
            }
        }
    });
    if started != Ok(true) {
        return;
    }
    while let Some(value) = RELEASING.try_with(|queue| queue.borrow_mut().as_mut().and_then(Vec::pop)).ok().flatten() {
        drop(value);
    }
    let _ = RELEASING.try_with(|queue| *queue.borrow_mut() = None);
}

impl<E: Element> Clone for Shared<E> {
    fn clone(&self) -> Self {
        match self {
            Shared::Own(items) => Shared::Own(Rc::clone(items)),
            Shared::InDocument(document, position) => Shared::InDocument(Rc::clone(document), *position),
        }
    }
}

impl<E: Element + PartialEq> PartialEq for Shared<E> {
    fn eq(&self, other: &Self) -> bool {
        let pair = (self.identity(), other.identity());
        if pair.0 == pair.1 || COMPARING.with(|comparing| comparing.borrow().contains(&pair)) {
            return true;
        }
        COMPARING.with(|comparing| comparing.borrow_mut().push(pair));
        let equal = self.len() == other.len() && self.iter().zip(other.iter()).all(|(mine, theirs)| mine == theirs);
        COMPARING.with(|comparing| comparing.borrow_mut().pop());
        equal
    }
}

impl<E: Element + fmt::Debug> fmt::Debug for Shared<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&write_once(self, "[...]", || format!("{:?}", self.iter().collect::<Vec<_>>())))
    }
}

/// Write shared items, or a stand-in when they are already being written, like Python's `repr`
/// for a list that holds itself. Takes the items, the stand-in and the writer. Returns the text.
pub fn write_once<E: Element>(items: &Shared<E>, stand_in: &str, write: impl FnOnce() -> String) -> String {
    let identity = items.identity();
    if WRITING.with(|writing| writing.borrow().contains(&identity)) {
        return stand_in.to_string();
    }
    WRITING.with(|writing| writing.borrow_mut().push(identity));
    let written = write();
    WRITING.with(|writing| writing.borrow_mut().pop());
    written
}
