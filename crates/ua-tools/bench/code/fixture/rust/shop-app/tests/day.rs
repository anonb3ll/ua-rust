use shop_core::stock::{Shelf, close_day, restock};
use shop_core::till::Till;

#[test]
fn a_day_ends() {
    let mut shelf = Shelf::new();
    restock(&mut shelf, "rice");
    assert_eq!(close_day(&Till::new()), 3);
}
