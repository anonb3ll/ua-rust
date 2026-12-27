import os

from fastapi import APIRouter

router = APIRouter(prefix="/orders")
DATABASE = os.environ["SHOP_DB"]


@router.post("")
def place(order: dict): ...


@router.get("/{order_id}")
def show(order_id: int): ...


@router.post("/{order_id}/cancel")
def cancel(order_id: int): ...
