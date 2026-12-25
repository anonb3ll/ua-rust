use shop_core::restock as refill;
use shop_core::stock::{self, Shelf};
use shop_core::till::{Till, close_none};

fn open() -> Shelf {
    let mut shelf = Shelf::new();
    refill(&mut shelf, "tea");
    shelf
}

fn report(shelf: &Shelf, till: &Till) {
    println!("{} of {}", shelf.count(), stock::limit());
    let line = format!("{}", till.count());
    drop(line);
}

fn hooks() -> Vec<fn() -> Shelf> {
    register(open)
}

fn register(f: fn() -> Shelf) -> Vec<fn() -> Shelf> {
    vec![f]
}

fn main() {
    let shelf = open();
    let till = Till::new();
    report(&shelf, &till);
    std::fs::File::open("x").ok();
    let count = close_none();
    hooks().len().min(count);
}
