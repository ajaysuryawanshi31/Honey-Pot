from flask import Flask, jsonify, render_template_string
import json
import threading

app = Flask(__name__)

DASHBOARD_HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Honeypot Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; background: #1a1a2e; color: #eee; margin: 0; padding: 20px; }
        h1 { color: #e94560; text-align: center; }
        .stats { display: flex; justify-content: center; gap: 20px; margin: 20px 0; }
        .stat-box { background: #16213e; padding: 20px; border-radius: 8px; text-align: center; min-width: 120px; }
        .stat-box h2 { color: #e94560; margin: 0; font-size: 2em; }
        .stat-box p  { margin: 5px 0 0; color: #aaa; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th { background: #16213e; padding: 10px; text-align: left; color: #e94560; }
        td { padding: 8px 10px; border-bottom: 1px solid #333; font-size: 13px; }
        tr:hover { background: #16213e; }
        .badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; }
        .ssh  { background: #2ecc71; color: #000; }
        .http { background: #3498db; color: #000; }
        .ftp  { background: #f39c12; color: #000; }
        .rdp  { background: #e74c3c; color: #fff; }
    </style>
    <meta http-equiv="refresh" content="10">
</head>
<body>
    <h1>🍯 Honeypot Dashboard</h1>
    <div class="stats">
        <div class="stat-box"><h2 id="total">-</h2><p>Total Events</p></div>
        <div class="stat-box"><h2 id="unique">-</h2><p>Unique IPs</p></div>
        <div class="stat-box"><h2 id="ssh_c">-</h2><p>SSH Hits</p></div>
        <div class="stat-box"><h2 id="http_c">-</h2><p>HTTP Hits</p></div>
        <div class="stat-box"><h2 id="ftp_c">-</h2><p>FTP Hits</p></div>
        <div class="stat-box"><h2 id="rdp_c">-</h2><p>RDP Hits</p></div>
    </div>
    <table>
        <tr>
            <th>Time</th>
            <th>Event</th>
            <th>IP</th>
            <th>Country</th>
            <th>ISP / Org</th>
            <th>Detail</th>
        </tr>
        <tbody id="rows"></tbody>
    </table>
    <script>
        fetch('/api/events').then(r => r.json()).then(data => {
            // Stats
            const ips     = new Set(data.map(e => e.ip));
            const ssh     = data.filter(e => e.event.startsWith("ssh")).length;
            const http    = data.filter(e => e.event.startsWith("http")).length;
            const ftp     = data.filter(e => e.event.startsWith("ftp")).length;
            const rdp     = data.filter(e => e.event.startsWith("rdp")).length;
            document.getElementById("total").innerText  = data.length;
            document.getElementById("unique").innerText = ips.size;
            document.getElementById("ssh_c").innerText  = ssh;
            document.getElementById("http_c").innerText = http;
            document.getElementById("ftp_c").innerText  = ftp;
            document.getElementById("rdp_c").innerText  = rdp;

            // Table rows (newest first)
            const rows = data.slice().reverse().slice(0, 100).map(e => {
                const svc = e.event.split("_")[0];
                const detail = e.username ? `${e.username}:${e.password || ""}` : (e.command || e.path || "");
                return `<tr>
                    <td>${e.timestamp.replace("T"," ").slice(0,19)}</td>
                    <td><span class="badge ${svc}">${e.event}</span></td>
                    <td>${e.ip}</td>
                    <td>${e.country || ""}</td>
                    <td>${e.org || ""}</td>
                    <td>${detail}</td>
                </tr>`;
            }).join("");
            document.getElementById("rows").innerHTML = rows;
        });
    </script>
</body>
</html>
"""


def load_events():
    events = []
    try:
        with open("logs/events.jsonl") as f:
            for line in f:
                line = line.strip()
                if line:
                    events.append(json.loads(line))
    except FileNotFoundError:
        pass
    return events


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/events")
def api_events():
    return jsonify(load_events()[-500:])


def start_dashboard(port=5050):
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)