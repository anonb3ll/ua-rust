import { Cart, emptyCart as fresh } from "./cart";
import * as money from "./money";

export function Total(props: { cart: Cart }) {
  return <b>{money.show(props.cart.total())}</b>;
}

export function CartView({ onPay }: { onPay: () => void }) {
  const cart = fresh();
  cart.add(2);
  return (
    <button onClick={pay}>
      <Total cart={cart} />
      {cart.total()}
    </button>
  );
}

function pay() {
  return new Cart().total();
}
