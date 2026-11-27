"""Clean Flask sample — safe patterns ReviewLens must NOT flag."""
import os
import secrets

import requests
import yaml
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")
DEBUG = False
ALLOWED_HOSTS = ["example.com"]
SESSION_COOKIE_SECURE = True
API_KEY = os.environ.get("API_KEY", "")


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    if user_id is None:
        return jsonify({"error": "missing id"}), 400
    import sqlite3
    conn = sqlite3.connect("app.db")
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
    finally:
        conn.close()
    return jsonify({"row": str(row)})


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return render_template("hello.html", name=name)


@app.route("/fetch")
def fetch():
    resp = requests.get("https://api.example.com/data", timeout=10)
    return jsonify({"status": resp.status_code})


@app.route("/login", methods=["POST"])
def login():
    password = request.form.get("password", "")
    if not password:
        return jsonify({"error": "missing password"}), 400
    import bcrypt
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    token = secrets.token_urlsafe(32)
    return jsonify({"token": token})


@app.route("/load", methods=["POST"])
def load():
    payload = request.get_json(silent=True) or {}
    cfg = yaml.safe_load(payload.get("config", ""))
    name = payload.get("name")
    if name is None:
        return jsonify({"error": "missing name"}), 400
    clean_name = name.strip()
    return jsonify({"name": clean_name})


def read_config(path):
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def add_item(item, items=None):
    if items is None:
        items = []
    items.append(item)
    return items


def process(data):
    try:
        value = int(data.get("count", 0))
    except ValueError:
        value = 0
    return value


def make_token():
    import jwt
    token = jwt.encode({"user": "x"}, os.environ.get("JWT_SECRET", ""), algorithm="HS256")
    return token


if __name__ == "__main__":
    app.run()
