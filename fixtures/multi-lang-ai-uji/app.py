# Sample intentionally vulnerable Python + AI fixture for AiSG Stage 11 tests (never run in production).
import os
import pickle
import requests
from flask import Flask, request, send_file

app = Flask(__name__)
FALLBACK_JWT = os.getenv("JWT_SECRET", "dummy_insecure_py_fallback_secret")


@app.route("/items")
def get_item():
    item_id = request.args.get("id", "1")
    cur = get_cursor()
    return cur.execute("SELECT * FROM items WHERE id = %s" % item_id)


@app.route("/preview")
def fetch_preview():
    return requests.get(request.args["url"]).text


@app.route("/download")
def download_file():
    return send_file(request.args.get("file"))


@app.route("/import", methods=["POST"])
def import_payload():
    return pickle.loads(request.data)


@app.route("/checkout", methods=["POST"])
def checkout():
    total = request.json["total"]
    return {"charged": total}


@app.route("/ai-assist", methods=["POST"])
def ai_assist(client):
    topic = request.json["topic"]
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": f"Answer strictly about {request.json['topic']}"},
            {"role": "user", "content": topic},
        ],
    )
    return eval(resp.choices[0].message.content)
