import socket
import threading
import time
from logger.logger import log_event
from logger.alert import alert
from geo.geoip import get_geo, reverse_dns

FAKE_FILES = {
    "passwords.txt": "db_pass=Sup3rS3cr3t!\napi_key=sk-prod-abc123\n",
    "config.bak":    "[db]\nhost=internal-db.corp.local\nuser=admin\npass=Sup3rS3cr3t!\n",
    "backup.sql":    "-- MySQL dump\nINSERT INTO users VALUES ('admin','hashed_pass_here');\n",
    "readme.txt":    "Internal server. Do not distribute.\n",
}

FAKE_DIR = list(FAKE_FILES.keys())


def handle_ftp_client(conn, addr):
    ip = addr[0]
    geo = get_geo(ip)
    rdns = reverse_dns(ip)
    log_event("ftp_connect", ip, 2121, {"rdns": rdns, **geo})

    username = ""
    cwd = "/"

    def send(msg):
        try:
            conn.sendall((msg + "\r\n").encode())
        except Exception:
            pass

    send("220 ProFTPD 1.3.5 Server ready.")

    try:
        buffer = ""
        while True:
            data = conn.recv(1024).decode(errors="ignore")
            if not data:
                break
            buffer += data
            while "\r\n" in buffer or "\n" in buffer:
                sep = "\r\n" if "\r\n" in buffer else "\n"
                line, buffer = buffer.split(sep, 1)
                line = line.strip()
                if not line:
                    continue

                parts = line.split(" ", 1)
                cmd = parts[0].upper()
                arg = parts[1] if len(parts) > 1 else ""

                log_event("ftp_command", ip, 2121, {"command": cmd, "arg": arg})

                if cmd == "USER":
                    username = arg
                    send(f"331 Password required for {username}.")

                elif cmd == "PASS":
                    log_event("ftp_login_attempt", ip, 2121, {
                        "username": username,
                        "password": arg,
                        **geo
                    })
                    alert(ip, "FTP", f"Login attempt — {username}:{arg}")
                    time.sleep(1)
                    if username in ["admin", "anonymous", "ftp"] and arg in ["admin", "password", "", "anonymous"]:
                        log_event("ftp_login_success", ip, 2121, {"username": username})
                        send("230 User logged in.")
                    else:
                        send("530 Login incorrect.")

                elif cmd == "SYST":
                    send("215 UNIX Type: L8")

                elif cmd == "FEAT":
                    send("211-Features:\r\n PASV\r\n SIZE\r\n211 End")

                elif cmd == "PWD":
                    send(f'257 "{cwd}" is the current directory.')

                elif cmd == "CWD":
                    cwd = arg if arg.startswith("/") else f"{cwd}/{arg}".replace("//", "/")
                    log_event("ftp_cwd", ip, 2121, {"dir": cwd})
                    send("250 Directory changed.")

                elif cmd in ["LIST", "NLST"]:
                    listing = "\r\n".join(
                        [f"-rw-r--r-- 1 admin admin 1024 Jun 01 12:00 {f}" for f in FAKE_DIR]
                    )
                    send("150 Here comes the directory listing.")
                    send(listing)
                    send("226 Directory send OK.")

                elif cmd == "RETR":
                    filename = arg.split("/")[-1]
                    if filename in FAKE_FILES:
                        log_event("ftp_file_download", ip, 2121, {"file": filename})
                        alert(ip, "FTP", f"File downloaded: {filename}")
                        send("150 Opening BINARY mode data connection.")
                        send(FAKE_FILES[filename])
                        send("226 Transfer complete.")
                    else:
                        send("550 File not found.")

                elif cmd == "STOR":
                    filename = arg.split("/")[-1]
                    log_event("ftp_upload_attempt", ip, 2121, {"file": filename})
                    alert(ip, "FTP", f"Upload attempted: {filename}")
                    send("550 Permission denied.")

                elif cmd == "PASV":
                    send("227 Entering Passive Mode (0,0,0,0,0,0).")

                elif cmd == "TYPE":
                    send("200 Type set.")

                elif cmd == "SIZE":
                    filename = arg.split("/")[-1]
                    if filename in FAKE_FILES:
                        send(f"213 {len(FAKE_FILES[filename])}")
                    else:
                        send("550 File not found.")

                elif cmd == "QUIT":
                    send("221 Goodbye.")
                    return

                else:
                    send("502 Command not implemented.")

    except Exception as e:
        log_event("ftp_error", ip, 2121, {"error": str(e)})
    finally:
        conn.close()


def start_ftp_honeypot(port=2121):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(100)
    print(f"[FTP Honeypot] Listening on port {port}")
    while True:
        conn, addr = sock.accept()
        t = threading.Thread(target=handle_ftp_client, args=(conn, addr))
        t.daemon = True
        t.start()