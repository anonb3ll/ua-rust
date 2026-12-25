export class Invoice {
  total(): number {
    return round(1.234);
  }
}

export function round(value: number): number {
  return Math.round(value * 100) / 100;
}

export const show = (value: number): string => `${round(value)} USD`;
