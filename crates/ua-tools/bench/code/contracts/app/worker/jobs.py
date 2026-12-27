import os

import requests

API = os.getenv("SHOP_URL", "http://localhost:8080")
LOG = "/var/log/shop/jobs.log"


def place(order):
    return requests.post(f"{API}/api/orders", json=order, timeout=5)


def status(order_id):
    return requests.get("%s/api/orders/%s" % (API, order_id), timeout=5)


def cancel(order_id):
    url = API + "/api/orders/" + str(order_id) + "/cancel"
    return requests.post(url, timeout=5)


def refund(order_id):
    return requests.post(f"{API}/api/orders/{order_id}/refund", timeout=5)


def start():
    os.environ["SHOP_PORT"] = "8080"
