from fastapi import FastAPI

from . import orders

app = FastAPI()
app.include_router(orders.router, prefix="/api")


@app.get("/api/version")
def version(): ...
