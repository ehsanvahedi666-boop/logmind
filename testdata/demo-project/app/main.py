import os
import json
import requests
from app.db import connect


def load_settings(path="config/settings.json"):
    with open(path) as fh:
        return json.load(fh)


def handler(event, cache={}):
    settings = load_settings()
    conn = connect(settings["database"]["host"], settings["database"]["port"])
    if event.get("user") == None:
        return {"status": 400}
    try:
        rows = conn.query("SELECT * FROM users WHERE id = %s" % event["user"])
    except:
        return {"status": 500}
    return {"status": 200, "rows": len(rowz)}
