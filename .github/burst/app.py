import os

mode = os.environ["MODE"]
if mode == "other":
    import aikido_zen
    aikido_zen.protect()
import logging  # noqa: E402
import threading  # noqa: E402

import pymysql  # noqa: E402
from flask import Flask, request  # noqa: E402

app = Flask(__name__)
own = threading.local()


def ask(sql, values=None):
    if not hasattr(own, "db"):
        own.db = pymysql.connect(host="127.0.0.1", user="shop", password="shop", database="shop", autocommit=True)
    with own.db.cursor() as cursor:
        cursor.execute(sql, values)
        return cursor.fetchall()


@app.get("/page")
def page():
    return "ok"


@app.post("/order")
def order():
    body = request.get_json()
    return {"out": [len(ask("SELECT * FROM p WHERE name = %s OR id = %s", (body["name"], body["items"][i % 2]["id"]))) for i in range(5)]}


@app.post("/attack")
def attack():
    return {"rows": len(ask(f"SELECT * FROM p WHERE name = '{request.get_json()['name']}'"))}


if mode == "wiqa":
    import wiqa
    logging.getLogger("wiqa").setLevel(100)
    app.wsgi_app = wiqa.WiqaWSGIMiddleware(app.wsgi_app, mode="block")
