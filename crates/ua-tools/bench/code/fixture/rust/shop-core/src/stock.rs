use crate::till::Till;

pub trait Audit {
    fn audit(&self) -> bool;
}

pub struct Shelf {
    items: Vec<String>,
}

impl Shelf {
    pub fn new() -> Self {
        Shelf { items: Vec::new() }
    }

    pub fn count(&self) -> usize {
        self.items.len()
    }

    pub fn is_low(&self) -> bool {
        self.count() < limit()
    }
}

impl Audit for Shelf {
    fn audit(&self) -> bool {
        self.count() > 0
    }
}

pub fn limit() -> usize {
    3
}

pub fn restock(shelf: &mut Shelf, name: &str) {
    if shelf.is_low() {
        shelf.items.push(name.to_string());
    }
}

pub fn close_day(till: &Till) -> usize {
    till.count() + limit()
}

pub fn audit_all(all: &[Box<dyn Audit>]) -> bool {
    all.iter().all(|a| a.audit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_shelf_is_low() {
        let shelf = Shelf::new();
        assert!(shelf.is_low());
        assert_eq!(limit(), 3);
    }
}
