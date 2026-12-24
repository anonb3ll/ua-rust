import functools

from shop import restock
from shop import rates
from shop.stock import Stock, limit as stock_limit


def traced(fn):
    @functools.wraps(fn)
    def run(*args):
        return fn(*args)

    return run


@traced
def open_shop():
    stock = Stock()
    restock(stock, "tea")
    return stock


def report(stock, table):
    print(stock_limit(), rates.limit(), rates.convert(1))
    return stock.count(), table["x"].count()


def schedule(run_later):
    run_later(open_shop)
