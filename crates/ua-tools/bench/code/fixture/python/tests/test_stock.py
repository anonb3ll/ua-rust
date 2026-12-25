from shop.app import open_shop
from shop.stock import Stock


def test_opening_restocks():
    assert open_shop().count() == 1


def test_new_stock_is_low():
    assert Stock().is_low()
