"""Stock keeping."""
from .rates import convert


class Ledger:
    def record(self, line):
        return line


class Stock(Ledger):
    def __init__(self):
        self.items = []

    def count(self):
        return len(self.items)

    def is_low(self):
        return self.count() < limit()

    def add(self, item):
        self.items.append(item)
        self.record(item)


def limit():
    return 3


def restock(stock: Stock, item):
    if stock.is_low():
        stock.add(item)


def value(stock: "Stock", unit):
    return convert(stock.count() * unit)
