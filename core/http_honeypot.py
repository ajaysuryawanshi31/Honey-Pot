from flask import Flask, request, render_template_string
from logger.logger import log_event
from logger.alert import alert
from geo.geoip import get_geo
import threading

app = Flask(__name__)

FAKE_LOGIN_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Admin Panel - Login</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f0f0f0; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-box { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 300px; }
        h2 { text-align: center; color: #333; }
        input { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; border: 1px solid #ddd; border-radius: 4px; }
        button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #0056b3; }
        p { text-align: center; color: #666; font-size: 12px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>Admin Panel</h2>
        <p>Internal use only. Unauthorized access is prohibited.</p>
        <form method="POST" action="/login">
            <input type="text"     name="username" placeholder="Username" required><br>
            <input type="password" name="password" placeholder="Password" required><br>
            <button type="submit">Login</button>
        </form>
    </div>
</body>
</html>
"""

FAKE_DASHBOARD = """
<!DOCTYPE html>
<html>
<head><title>Admin Dashboard</title></head>
<body>
    <h1>Welcome, Administrator</h1>
    <p>Server Status: Online</p>
    <p>Last Login: 2024-06-01 12:00:00</p>
    <a href="/files">View Files</a> |
    <a href="/db">Database</a> |
    <a href="/logout">Logout</a>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def index():
    ip = request.remote_addr
    log_event("http_visit", ip, 8080, {
        "path": "/",
        "user_agent": request.user_agent.string
    })
    return render_template_string(FAKE_LOGIN_PAGE)


@app.route("/login", methods=["POST"])
def login():
    ip = request.remote_addr
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    geo = get_geo(ip)
    log_event("http_login_attempt", ip, 8080, {
        "username": username,
        "password": password,
        "user_agent": request.user_agent.string,
        **geo
    })
    alert(ip, "HTTP", f"Login attempt — {username}:{password}")
    # Let some common creds succeed for deeper logging
    if username in ["admin", "administrator"] and password in ["admin", "password", "Admin123"]:
        log_event("http_login_success", ip, 8080, {"username": username})
        return render_template_string(FAKE_DASHBOARD)
    return "Invalid credentials. Access denied.", 403


@app.route("/admin", methods=["GET"])
def admin():
    ip = request.remote_addr
    log_event("http_admin_probe", ip, 8080, {
        "user_agent": request.user_agent.string
    })
    return render_template_string(FAKE_LOGIN_PAGE)


@app.route("/phpmyadmin", methods=["GET"])
@app.route("/wp-admin", methods=["GET"])
@app.route("/wp-login.php", methods=["GET"])
@app.route("/.env", methods=["GET"])
@app.route("/config.php", methods=["GET"])
def probe():
    ip = request.remote_addr
    path = request.path
    log_event("http_probe", ip, 8080, {
        "path": path,
        "user_agent": request.user_agent.string
    })
    alert(ip, "HTTP", f"Probe detected: {path}")
    return "Not Found", 404


@app.route("/canary/<token>", methods=["GET"])
def canary(token):
    ip = request.remote_addr
    geo = get_geo(ip)
    log_event("canary_token_triggered", ip, 8080, {
        "token": token,
        "user_agent": request.user_agent.string,
        **geo
    })
    alert(ip, "CANARY", f"Canary token triggered: {token} from {ip}")
    return "", 200


def start_http_honeypot(port=8080):
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)