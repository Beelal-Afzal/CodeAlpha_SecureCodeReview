# Secure Coding Review Report
### CodeAlpha Cybersecurity Internship — Task 3
**Prepared by:** Bilal | National Textile University, Multan
**Date:** May 2026
**Target Application:** `vulnerable_app.py` (Python / Flask)
**Review Method:** Manual Code Inspection + Static Analysis Principles

---

## 1. Executive Summary

A security audit was conducted on a Python Flask web application (`vulnerable_app.py`). The review identified **7 critical or high-severity vulnerabilities** spanning SQL injection, command injection, weak cryptography, path traversal, open redirect, hardcoded secrets, and insecure debug configuration. Each vulnerability is documented below with root cause analysis, proof-of-concept exploit scenario, and a secure code fix.

---

## 2. Vulnerability Findings

---

### VULN-01 — Hardcoded Secret Key
| Field | Detail |
|-------|--------|
| **Severity** | High |
| **Location** | `Line 14: SECRET_KEY = "admin123"` |
| **CWE** | CWE-798: Use of Hard-coded Credentials |

**Description:**
The application's secret key is embedded directly in source code. Anyone with access to the repository can extract it and forge session tokens or CSRF tokens.

**Vulnerable Code:**
```python
SECRET_KEY = "admin123"
```

**Secure Fix:**
```python
import os
SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY environment variable not set!")
```
Store the actual key in a `.env` file (never committed to Git) or a secrets manager like AWS Secrets Manager.

---

### VULN-02 — SQL Injection
| Field | Detail |
|-------|--------|
| **Severity** | Critical |
| **Location** | `/login` route, Line 27 |
| **CWE** | CWE-89: SQL Injection |

**Description:**
User input is concatenated directly into a SQL query without sanitization. An attacker can bypass authentication or dump the entire database.

**Vulnerable Code:**
```python
query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
conn.execute(query)
```

**Exploit Scenario:**
Entering `' OR '1'='1` as the username logs in without a valid password.

**Secure Fix:**
```python
query = "SELECT * FROM users WHERE username = ? AND password = ?"
user = conn.execute(query, (username, hashed_password)).fetchone()
```
Always use **parameterized queries** (prepared statements). Never interpolate user input into SQL strings.

---

### VULN-03 — Command Injection
| Field | Detail |
|-------|--------|
| **Severity** | Critical |
| **Location** | `/ping` route, Line 38 |
| **CWE** | CWE-78: OS Command Injection |

**Description:**
The `host` parameter is passed directly to a shell command. An attacker can execute arbitrary OS commands on the server.

**Vulnerable Code:**
```python
result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
```

**Exploit Scenario:**
Requesting `/ping?host=127.0.0.1;cat /etc/passwd` leaks the system password file.

**Secure Fix:**
```python
import ipaddress, subprocess

def is_valid_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

@app.route('/ping')
def ping():
    host = request.args.get('host', '')
    if not is_valid_ip(host):
        return "Invalid IP address", 400
    result = subprocess.check_output(["ping", "-c", "1", host])  # no shell=True
    return result
```
Use a list for arguments instead of a shell string, and validate all input first.

---

### VULN-04 — Weak Password Hashing (MD5)
| Field | Detail |
|-------|--------|
| **Severity** | High |
| **Location** | `hash_password_weak()`, Line 44 |
| **CWE** | CWE-916: Use of Password Hash With Insufficient Computational Effort |

**Description:**
MD5 is a fast-hashing algorithm with no salt. Passwords hashed with MD5 can be cracked almost instantly using rainbow table attacks or GPU brute force.

**Vulnerable Code:**
```python
return hashlib.md5(password.encode()).hexdigest()
```

**Secure Fix:**
```python
import bcrypt

def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))

def verify_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)
```
Use **bcrypt**, **scrypt**, or **Argon2** — algorithms designed to be slow and salted by default.

---

### VULN-05 — Path Traversal
| Field | Detail |
|-------|--------|
| **Severity** | Critical |
| **Location** | `/file` route, Line 51 |
| **CWE** | CWE-22: Path Traversal |

**Description:**
The filename from user input is appended directly to a base path with no validation. An attacker can request `../../etc/passwd` to read arbitrary files on the server.

**Vulnerable Code:**
```python
with open(f"/var/www/uploads/{filename}") as f:
    return f.read()
```

**Exploit Scenario:**
`/file?name=../../etc/passwd` reads the system user database.

**Secure Fix:**
```python
import os
from flask import abort

UPLOAD_FOLDER = "/var/www/uploads"

@app.route('/file')
def read_file():
    filename = request.args.get('name', '')
    safe_path = os.path.realpath(os.path.join(UPLOAD_FOLDER, filename))
    if not safe_path.startswith(UPLOAD_FOLDER):
        abort(403)  # Block directory traversal
    with open(safe_path) as f:
        return f.read()
```
Use `os.path.realpath()` to resolve the full path and verify it stays within the allowed directory.

---

### VULN-06 — Open Redirect
| Field | Detail |
|-------|--------|
| **Severity** | Medium |
| **Location** | `/redirect` route, Line 58 |
| **CWE** | CWE-601: URL Redirection to Untrusted Site |

**Description:**
The redirect target is taken directly from user input, enabling phishing attacks where users are sent from a trusted domain to a malicious one.

**Vulnerable Code:**
```python
return redirect(url)
```

**Exploit Scenario:**
`/redirect?next=https://evil-phishing-site.com` — victims trust the original domain URL but end up on an attacker site.

**Secure Fix:**
```python
from urllib.parse import urlparse

ALLOWED_HOSTS = {'yourdomain.com', 'www.yourdomain.com'}

@app.route('/redirect')
def safe_redirect():
    url = request.args.get('next', '/')
    parsed = urlparse(url)
    if parsed.netloc and parsed.netloc not in ALLOWED_HOSTS:
        return redirect('/')
    return redirect(url)
```

---

### VULN-07 — Debug Mode Enabled in Production
| Field | Detail |
|-------|--------|
| **Severity** | High |
| **Location** | `Line 63: app.run(debug=True)` |
| **CWE** | CWE-94: Improper Control of Generation of Code |

**Description:**
Flask's debug mode exposes an interactive Python debugger in the browser. Anyone who triggers an exception can execute arbitrary Python code on the server.

**Vulnerable Code:**
```python
app.run(debug=True)
```

**Secure Fix:**
```python
debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
app.run(debug=debug_mode)
```
Debug mode must **never** be enabled in production. Use environment variables to toggle it.

---

## 3. Vulnerability Summary Table

| ID | Vulnerability | Severity | CWE |
|----|--------------|----------|-----|
| VULN-01 | Hardcoded Secret Key | High | CWE-798 |
| VULN-02 | SQL Injection | **Critical** | CWE-89 |
| VULN-03 | Command Injection | **Critical** | CWE-78 |
| VULN-04 | Weak Password Hashing (MD5) | High | CWE-916 |
| VULN-05 | Path Traversal | **Critical** | CWE-22 |
| VULN-06 | Open Redirect | Medium | CWE-601 |
| VULN-07 | Debug Mode Enabled | High | CWE-94 |

---

## 4. Secure Coding Best Practices

1. **Never trust user input.** Validate, sanitize, and whitelist all data coming from the user.
2. **Use parameterized queries** for all database interactions.
3. **Avoid shell=True** in subprocess calls. Prefer argument lists.
4. **Store secrets in environment variables** or a vault — never in source code.
5. **Use strong password hashing:** bcrypt, scrypt, or Argon2.
6. **Validate file paths** to prevent directory traversal.
7. **Disable debug mode** in production environments.
8. **Implement proper error handling** — never expose stack traces to end users.
9. **Apply the Principle of Least Privilege** — run services with minimal permissions.
10. **Conduct regular code reviews and use SAST tools** like Bandit (Python), SonarQube, or Semgrep.

---

## 5. Tools Used

| Tool | Purpose |
|------|---------|
| **Manual Inspection** | Primary review method |
| **Bandit** | Python static analysis for security issues |
| **OWASP Top 10** | Reference for vulnerability classification |
| **CWE Database** | Common Weakness Enumeration for categorization |

---

## 6. Conclusion

The audited application contained multiple critical vulnerabilities that could allow full server compromise, authentication bypass, and data exfiltration. All vulnerabilities have been documented with secure code alternatives. Following the remediation steps and secure coding best practices above will significantly reduce the attack surface of the application.

---

*Report prepared for CodeAlpha Cybersecurity Internship — Task 3: Secure Coding Review*
