const { round } = require("./money");
const { emptyCart } = require("./index");

function checkout(invoice) {
  const cart = emptyCart();
  return round(invoice.total()) + cart.lines.length;
}

module.exports = { checkout };
