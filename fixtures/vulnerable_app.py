"""Vulnerable Flask/Django sample — DO NOT USE AS REAL CODE.

Every line marked VULN is intentionally insecure, for ReviewLens tests only.
"""
import os
import pickle
import random
import subprocess

import requests
import yaml
from flask import Flask, request
from markupsafe import mark_safe

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-secret-hardcoded-key-12345"  # VULN RL-PY-12
SECRET_KEY = "django-insecure-abc123xyz789"  # VULN RL-PY-12
DEBUG = True  # VULN RL-PY-13
ALLOWED_HOSTS = ["*"]  # VULN RL-PY-14
SESSION_COOKIE_SECURE = False  # VULN RL-PY-16
API_KEY = "sk-live-abcdef1234567890"  # VULN RL-PY-18
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # VULN RL-PY-19


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    import sqlite3
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")  # VULN RL-PY-01 + RL-PY-45
    cur.execute("SELECT * FROM users WHERE name = '" + user_id + "'")  # VULN RL-PY-01
    return "ok"


@app.route("/search")
def search():
    name = request.args.get("q")
    rows = User.objects.raw(f"SELECT * FROM users WHERE name = '{name}'")  # VULN RL-PY-02
    return "ok"


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return mark_safe(f"<h1>Hello {name}</h1>")  # VULN RL-PY-03


@app.route("/page")
def page():
    from flask import render_template_string
    return render_template_string("<h1>Hello " + request.args.get("name") + "</h1>")  # VULN RL-PY-06


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    resp = requests.get(request.args.get("url"))  # VULN RL-PY-09
    resp2 = requests.get("https://example.com", verify=False)  # VULN RL-PY-11
    import urllib.request
    data = urllib.request.urlopen(request.args.get("url")).read()  # VULN RL-PY-10
    return resp.text


@app.route("/login", methods=["POST"])
def login():
    password = request.form.get("password")
    import hashlib
    hashed = hashlib.md5(password.encode()).hexdigest()  # VULN RL-PY-17 + RL-PY-38
    token = random.randint(100000, 999999)  # VULN RL-PY-30 (token var? see below)
    reset_token = random.choice("abcdefghij")  # VULN RL-PY-30
    stored = open("users.txt").read()  # VULN RL-PY-39 (open without with)
    return "ok"


@app.route("/load", methods=["POST"])
def load():
    data = request.data
    obj = pickle.loads(data)  # VULN RL-PY-20
    cfg = yaml.load(request.data)  # VULN RL-PY-21
    result = eval(request.form.get("expr"))  # VULN RL-PY-22
    os.system("ls " + request.args.get("dir"))  # VULN RL-PY-23
    subprocess.run("echo hello", shell=True)  # VULN RL-PY-23
    subprocess.run(request.args.get("cmd"), shell=False)  # VULN RL-PY-44
    return "ok"


@app.route("/file")
def read_file():
    content = open("/data/" + request.args.get("name")).read()  # VULN RL-PY-25 + RL-PY-39
    from flask import send_file
    return send_file("/data/" + request.args.get("f"))  # VULN RL-PY-26


def risky_helpers(user):
    name = user.get("name").strip()  # VULN RL-PY-31 (None deref chain)
    try:
        do_work()
    except:  # VULN RL-PY-32
        pass
    try:
        do_other()
    except Exception:
        pass  # VULN RL-PY-33
    return name


def add_item(item, items=[]):  # VULN RL-PY-34
    items.append(item)
    return items


counter = 0


def bump():
    global counter
    counter = counter + 1  # VULN RL-PY-35
    return counter


def insecure_bits():
    import ssl
    ctx = ssl._create_unverified_context()  # VULN RL-PY-41
    r = requests.get("http://example.com/data")  # VULN RL-PY-42
    import tempfile
    path = tempfile.mktemp()  # VULN RL-PY-43
    os.chmod("/tmp/x", 0o777)  # VULN RL-PY-40
    from cryptography.fernet import Fernet
    key = Fernet("hardcoded-fernet-key-1234567890abcdef=")  # VULN RL-PY-37
    return ctx


def make_token():
    import jwt
    token = jwt.encode({"user": "x"}, "secret", algorithm="none")  # VULN RL-PY-28
    return token


if __name__ == "__main__":
    app.run(debug=True)  # VULN RL-PY-15
