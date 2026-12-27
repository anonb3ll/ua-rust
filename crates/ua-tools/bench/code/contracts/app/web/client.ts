import { PATHS } from "./paths";

const BASE = import.meta.env.SHOP_URL;

export async function stock(sku: string) {
  return fetch(`${BASE}/api/stock/${sku}`);
}

export async function addStock(body: string) {
  return fetch(`${BASE}/api/stock`, { method: "POST", body });
}

export async function recount(sku: string, n: number) {
  return request("PUT", `/api/stock/${sku}/count`, { n });
}

export async function lowStock() {
  return fetch(PATHS.low);
}

export async function search(q: string) {
  if (location.pathname.startsWith("/api/search")) return null;
  return fetch("/api/search?q=" + q);
}

export async function order(id: number) {
  return api.get("/api/orders/" + id, { headers: { Accept: "text/html" } });
}

export async function forget(sku: string) {
  return fetch(`${BASE}/api/stock/${sku}`, { method: "DELETE" });
}
