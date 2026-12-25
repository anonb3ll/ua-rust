import { Cart } from "./cart";

function filled(): Cart {
  const cart = new Cart();
  cart.add(1);
  return cart;
}

test("adds up", () => {
  expect(filled().total()).toBe(1);
});
