"""
vulnerable_app.py — Intentionally Insecure Flask App
Used as the TARGET for the Secure Coding Review (Task 3).
DO NOT deploy this app in any real environment.
"""

from flask import Flask, request, redirect
import sqlite3
import subprocess
import hashlib
import os

app = Flask(__name__)
SECRET_KEY = "admin123"          # Hardcoded secret  ← VULN-01
DB_PATH    = "users.db"


# ── DB helper ──────────────────────────────────────────────────────────────
def get_db():
    return sqlite3.connect(DB_PATH)


# ── VULN-02 : SQL Injection ─────────────────────────────────────────────────
@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    # Vulnerable: direct string interpolation → SQL injection
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    conn = get_db()
    user = conn.execute(query).fetchone()
    conn.close()

    if user:
        return f"Welcome {username}!"
    return "Invalid credentials", 401


# ── VULN-03 : Command Injection ─────────────────────────────────────────────
@app.route('/ping', methods=['GET'])
def ping():
    host = request.args.get('host', '127.0.0.1')
    # Vulnerable: user input passed directly to shell
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return result


# ── VULN-04 : Weak Password Hashing ─────────────────────────────────────────
def hash_password_weak(password):
    # Vulnerable: MD5 is cryptographically broken
    return hashlib.md5(password.encode()).hexdigest()


# ── VULN-05 : Path Traversal ─────────────────────────────────────────────────
@app.route('/file', methods=['GET'])
def read_file():
    filename = request.args.get('name')
    # Vulnerable: no path sanitization → can read /etc/passwd etc.
    with open(f"/var/www/uploads/{filename}") as f:
        return f.read()


# ── VULN-06 : Open Redirect ──────────────────────────────────────────────────
@app.route('/redirect')
def open_redirect():
    url = request.args.get('next', '/')
    # Vulnerable: redirects to any URL supplied by user
    return redirect(url)


# ── VULN-07 : Debug Mode Enabled ─────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True)     # Exposes interactive debugger to anyone
