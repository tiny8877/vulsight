# ============================================
# INTENTIONALLY VULNERABLE PYTHON CODE FOR TESTING
# DO NOT USE IN PRODUCTION
# ============================================

import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, render_template_string

app = Flask(__name__)

# ----- SQL Injection (CWE-89) -----
def get_user(username):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect("app.db")
    results = conn.execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'")
    return str(results.fetchall())


# ----- Command Injection (CWE-78) -----
@app.route("/ping")
def ping():
    host = request.args.get("host")
    output = os.popen("ping -c 4 " + host).read()
    return f"<pre>{output}</pre>"


@app.route("/lookup")
def dns_lookup():
    domain = request.args.get("domain")
    result = subprocess.check_output("nslookup " + domain, shell=True)
    return result


@app.route("/backup")
def backup():
    filename = request.form.get("filename")
    os.system("tar czf /backups/" + filename + ".tar.gz /data/")
    return "Backup complete"


# ----- Server-Side Template Injection / SSTI (CWE-1336) -----
@app.route("/greet")
def greet():
    name = request.args.get("name", "World")
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)


@app.route("/preview")
def preview_template():
    user_template = request.args.get("template")
    return render_template_string(user_template)


# ----- Insecure Deserialization (CWE-502) -----
@app.route("/load_session")
def load_session():
    import base64
    data = request.cookies.get("session")
    session_obj = pickle.loads(base64.b64decode(data))
    return f"Welcome back, {session_obj['username']}"


@app.route("/import_data", methods=["POST"])
def import_data():
    uploaded = request.files["data"]
    obj = pickle.load(uploaded)
    return f"Imported {len(obj)} records"


# ----- SSRF (CWE-918) -----
@app.route("/fetch")
def fetch_url():
    import urllib.request
    url = request.args.get("url")
    response = urllib.request.urlopen(url)
    return response.read()


# ----- Path Traversal (CWE-22) -----
@app.route("/read")
def read_file():
    filename = request.args.get("file")
    with open("/uploads/" + filename, "r") as f:
        return f.read()


# ----- Hardcoded Secrets -----
DATABASE_PASSWORD = "admin123"
SECRET_KEY = "super-secret-key-do-not-share"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


# ----- Code Injection via eval (CWE-94) -----
@app.route("/calc")
def calculator():
    expression = request.args.get("expr")
    result = eval(expression)
    return str(result)


if __name__ == "__main__":
    app.run(debug=True)
