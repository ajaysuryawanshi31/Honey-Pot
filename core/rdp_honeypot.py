import socket
import threading
import time
import struct
from logger.logger import log_event
from logger.alert import alert
from geo.geoip import get_geo, reverse_dns

FAKE_BANNER = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x124\x00\x02\x01\x08\x00\x02\x00\x00\x00"

FAKE_ACCOUNTS = {
    "administrator": "Welcome to Windows Server 2019",
    "admin":         "Welcome to Windows Server 2019",
    "user":          "Welcome to Windows Desktop",
}


def parse_rdp_cookie(data: bytes) -> dict:
    """Extract username from RDP connection request cookie."""
    result = {"username": "", "domain": "", "raw": data.hex()}
    try:
        text = data.decode("utf-8", errors="ignore")
        if "Cookie: mstshash=" in text:
            start = text.index("Cookie: mstshash=") + len("Cookie: mstshash=")
            end = text.find("\r\n", start)
            result["username"] = text[start:end].strip()
    except Exception:
        pass
    return result


def send_rdp_response(conn):
    """Send fake RDP connection confirm packet."""
    packet = (
        b"\x03\x00\x00\x13"
        b"\x0e"
        b"\xd0"
        b"\x00\x00"
        b"\x00\x00"
        b"\x00"
        b"\x02\x01\x08\x00"
        b"\x02\x00\x00\x00"
    )
    try:
        conn.sendall(packet)
    except Exception:
        pass


def build_auth_failure_packet() -> bytes:
    """Fake Windows NLA authentication failure response."""
    return (
        b"\x03\x00\x00\x1a"
        b"\x15\xd0\x00\x00"
        b"\x00\x00\x00"
        b"\x02\x01\x08\x00"
        b"\x03\x00\x00\x00"
        b"\x00\x00\x00\x00"
    )


def fake_session_response(conn, username: str):
    """Send fake Windows session established response."""
    try:
        msg = f"[Windows Server 2019 - Session started for {username}]"
        payload = msg.encode("utf-8")
        length = len(payload) + 4
        header = struct.pack(">BBH", 0x03, 0x00, length)
        conn.sendall(header + payload)
        time.sleep(3)
    except Exception:
        pass


def extract_credentials(data: bytes) -> dict:
    """Attempt to extract credentials from RDP/NTLM packets."""
    result = {"username": "", "password": "", "domain": ""}
    try:
        text = data.decode("utf-16-le", errors="ignore")
        parts = [p.strip() for p in text.split("\x00") if p.strip()]
        if len(parts) >= 1:
            result["username"] = parts[0]
        if len(parts) >= 2:
            result["password"] = parts[1]
        if len(parts) >= 3:
            result["domain"] = parts[2]
    except Exception:
        pass
    try:
        text_utf8 = data.decode("utf-8", errors="ignore")
        if "user=" in text_utf8:
            result["username"] = text_utf8.split("user=")[1].split("&")[0]
        if "pass=" in text_utf8:
            result["password"] = text_utf8.split("pass=")[1].split("&")[0]
    except Exception:
        pass
    return result


def handle_rdp_client(conn, addr):
    ip = addr[0]
    geo = get_geo(ip)
    rdns = reverse_dns(ip)

    log_event("rdp_connect", ip, 3389, {
        "rdns": rdns,
        **geo
    })
    alert(ip, "RDP", f"New RDP connection from {ip}")

    try:
        # Phase 1 — Initial connection
        data = conn.recv(1024)
        if not data:
            return

        cookie_info = parse_rdp_cookie(data)
        if cookie_info["username"]:
            log_event("rdp_username_extracted", ip, 3389, {
                "username": cookie_info["username"],
                **geo
            })

        send_rdp_response(conn)
        time.sleep(0.5)

        # Phase 2 — Auth attempts
        attempts = 0
        max_attempts = 5

        while attempts < max_attempts:
            data = conn.recv(4096)
            if not data:
                break

            attempts += 1
            extracted = extract_credentials(data)
            username = extracted.get("username", "") or cookie_info.get("username", "unknown")
            password = extracted.get("password", "")
            domain   = extracted.get("domain", "")

            log_event("rdp_auth_attempt", ip, 3389, {
                "attempt":  attempts,
                "username": username,
                "password": password,
                "domain":   domain,
                **geo
            })
            alert(ip, "RDP", f"Auth attempt {attempts} — {domain}\\{username}:{password}")

            time.sleep(2)

            if username.lower() in FAKE_ACCOUNTS and password in ["password", "Password1", "Admin123", "123456"]:
                log_event("rdp_login_success", ip, 3389, {
                    "username": username,
                    "password": password,
                    "domain":   domain
                })
                alert(ip, "RDP", f"Successful login — {username}:{password}")
                fake_session_response(conn, username)
                break
            else:
                conn.sendall(build_auth_failure_packet())

        if attempts >= max_attempts:
            log_event("rdp_brute_force", ip, 3389, {
                "total_attempts": attempts,
                **geo
            })
            alert(ip, "RDP", f"Brute force detected — {attempts} attempts from {ip}")

    except Exception as e:
        log_event("rdp_error", ip, 3389, {"error": str(e)})
    finally:
        conn.close()
        log_event("rdp_disconnect", ip, 3389, {})


def start_rdp_honeypot(port=3389):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(100)
    print(f"[RDP Honeypot] Listening on port {port}")
    while True:
        conn, addr = sock.accept()
        t = threading.Thread(target=handle_rdp_client, args=(conn, addr))
        t.daemon = True
        t.start()