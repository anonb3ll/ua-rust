import { round } from "./money";

export interface Priced {
  total(): number;
}

export class Cart implements Priced {
  private lines: number[] = [];

  add(price: number): void {
    this.lines.push(price);
  }

  total(): number {
    return round(this.sum());
  }

  private sum(): number {
    return this.lines.reduce((a, b) => a + b, 0);
  }
}

export function emptyCart(): Cart {
  return new Cart();
}
