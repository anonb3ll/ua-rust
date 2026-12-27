pub struct Shop {
    base: String,
    http: Client,
}

impl Shop {
    pub async fn note(&self, id: u64) -> Result<Response> {
        self.http.get(format!("{}/api/notes/{id}", self.base)).send().await
    }

    pub async fn drop_note(&self, id: u64) -> Result<Response> {
        let url = format!("{base}/api/notes/{id}", base = self.base);
        self.http.delete(url).send().await
    }

    pub async fn healthy(&self) -> bool {
        self.http.get("https://shop.example.com/healthz").send().await.is_ok()
    }

    pub fn from_settings() -> Shop {
        Shop::new(std::env::var("SHOP_URL").unwrap_or_default())
    }
}
