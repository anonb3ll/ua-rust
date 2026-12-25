pub struct Till {
    coins: usize,
}

impl Till {
    pub fn new() -> Self {
        Till { coins: 0 }
    }

    pub fn count(&self) -> usize {
        self.coins
    }
}

pub fn limit() -> usize {
    100
}

pub fn is_full(till: &Till) -> bool {
    till.count() >= limit()
}
