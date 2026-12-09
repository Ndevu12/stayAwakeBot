//! The items of a list, mapping or set, shared by every alias of it and filled once after it is
//! made.

use std::cell::{OnceCell, RefCell};
use std::fmt;
use std::ops::Deref;
use std::rc::Rc;

thread_local! {
    static COMPARING: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
    static WRITING: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

/// Items shared by every value that holds them.
pub struct Shared<E>(Rc<OnceCell<Vec<E>>>);

impl<E> Shared<E> {
    /// Hold items. Takes them. Returns the shared items.
    pub fn filled(items: Vec<E>) -> Shared<E> {
        let cell = OnceCell::new();
        let _ = cell.set(items);
        Shared(Rc::new(cell))
    }

    /// Make shared items that are filled later. Returns them, empty until filled.
    pub fn pending() -> Shared<E> {
        Shared(Rc::new(OnceCell::new()))
    }

    /// Fill pending items once. Takes the items.
    pub fn fill(&self, items: Vec<E>) {
        let _ = self.0.set(items);
    }

    /// Return an address naming these items, the same for every alias of them. Returns it.
    pub fn address(&self) -> usize {
        Rc::as_ptr(&self.0) as usize
    }
}

impl<E> Deref for Shared<E> {
    type Target = [E];

    fn deref(&self) -> &[E] {
        self.0.get().map_or(&[], Vec::as_slice)
    }
}

impl<E> Clone for Shared<E> {
    fn clone(&self) -> Self {
        Shared(Rc::clone(&self.0))
    }
}

impl<E: PartialEq> PartialEq for Shared<E> {
    fn eq(&self, other: &Self) -> bool {
        let pair = (self.address(), other.address());
        if pair.0 == pair.1 || COMPARING.with(|comparing| comparing.borrow().contains(&pair)) {
            return true;
        }
        COMPARING.with(|comparing| comparing.borrow_mut().push(pair));
        let equal = **self == **other;
        COMPARING.with(|comparing| comparing.borrow_mut().pop());
        equal
    }
}

impl<E: fmt::Debug> fmt::Debug for Shared<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let address = self.address();
        if WRITING.with(|writing| writing.borrow().contains(&address)) {
            return formatter.write_str("[...]");
        }
        WRITING.with(|writing| writing.borrow_mut().push(address));
        let written = formatter.debug_list().entries(self.iter()).finish();
        WRITING.with(|writing| writing.borrow_mut().pop());
        written
    }
}

/// Write shared items, or a stand-in when they are already being written, as Python's `repr`
/// does for a list that holds itself. Takes the items, the stand-in and the writer. Returns the text.
pub fn write_once<E>(items: &Shared<E>, stand_in: &str, write: impl FnOnce() -> String) -> String {
    let address = items.address();
    if WRITING.with(|writing| writing.borrow().contains(&address)) {
        return stand_in.to_string();
    }
    WRITING.with(|writing| writing.borrow_mut().push(address));
    let written = write();
    WRITING.with(|writing| writing.borrow_mut().pop());
    written
}
