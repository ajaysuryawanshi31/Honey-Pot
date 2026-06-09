import socket
import threading
import paramiko
import time
import os
from logger.logger import log_event
from logger.alert import alert
from geo.geoip import get_geo, reverse_dns

HOST_KEY = paramiko.RSAKey.generate(2048)
FAKE_BANNER = "SSH-2.0-OpenSSH_7.4"

FAKE_FILES = {
    "/etc/passwd":                  "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin:/home/admin:/bin/bash\n",
    "/etc/hostname":                "prod-server-01\n",
    "/etc/hosts":                   "127.0.0.1 localhost\n192.168.1.1 gateway\n",
    "/home/admin/passwords.txt":    "db_pass=Sup3rS3cr3t!\napi_key=sk-prod-abc123\n",
    "/home/admin/.bash_history":    "ls\ncd /var/www\ncat /home/admin/passwords.txt\nmysql -u root -p\n",
    "/var/log/auth.log":            "Jun 1 12:00:01 prod-server-01 sshd[1234]: Accepted password for admin\n",
}

FAKE_COMMANDS = {
    "whoami":               "admin\n",
    "id":                   "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)\n",
    "uname -a":             "Linux prod-server-01 4.15.0-112-generic #113-Ubuntu SMP x86_64 GNU/Linux\n",
    "hostname":             "prod-server-01\n",
    "pwd":                  "/home/admin\n",
    "ls":                   "passwords.txt  .bash_history  .ssh\n",
    "ls -la":               "total 20\ndrwxr-xr-x 3 admin admin 4096 Jun 1 11:00 .\n-rw-r--r-- 1 admin admin 52 Jun 1 11:00 passwords.txt\n-rw------- 1 admin admin 123 Jun 1 10:30 .bash_history\n",
    "ls /":                 "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var\n",
    "ps aux":               "root      1  0.0  0.1  37400  5688 ?  Ss   May20   0:04 /sbin/init\nadmin  1234  0.0  0.1  13376  3412 pts/0 Ss 12:00   0:00 -bash\n",
    "ifconfig":             "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.1.100  netmask 255.255.255.0\n",
    "netstat -an":          "tcp  0  0 0.0.0.0:22   0.0.0.0:*  LISTEN\ntcp  0  0 0.0.0.0:80   0.0.0.0:*  LISTEN\n",
    "env":                  "HOME=/home/admin\nUSER=admin\nPATH=/usr/local/bin:/usr/bin\nDB_PASS=Sup3rS3cr3t!\n",
    "cat /etc/passwd":      FAKE_FILES["/etc/passwd"],
    "cat /home/admin/passwords.txt": FAKE_FILES["/home/admin/passwords.txt"],
    "cat /home/admin/.bash_history": FAKE_FILES["/home/admin/.bash_history"],
    "w":                    " 12:00:01 up 10 days,  3:22,  1 user,  load average: 0.01\n",
    "uptime":               " 12:00:01 up 10 days,  3:22,  1 user,  load average: 0.01, 0.05, 0.05\n",
    "df -h":                "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        50G   20G   30G  40% /\n",
    "free -m":              "              total        used        free\nMem:           7982        3241        4741\n",
}


class FakeSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        geo = get_geo(self.client_ip)
        rdns = reverse_dns(self.client_ip)
        log_event("ssh_login_attempt", self.client_ip, 2222, {
            "username": username,
            "password": password,
            "rdns": rdns,
            **geo
        })
        alert(self.client_ip, "SSH", f"Login attempt — {username}:{password}")
        time.sleep(1.5)
        if username in ["admin", "root"] and password in ["admin", "password", "123456", "root", "toor"]:
            log_event("ssh_login_success", self.client_ip, 2222, {
                "username": username,
                "password": password
            })
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def get_allowed_auths(self, username):
        return "password"


def fake_shell(channel, client_ip):
    """Simulate a fake interactive shell session."""
    channel.send("Welcome to Ubuntu 18.04.5 LTS\r\n")
    channel.send("Last login: Mon Jun  1 11:00:00 2024 from 192.168.1.50\r\n\r\n")
    channel.send("admin@prod-server-01:~$ ")

    command_buffer = ""
    while True:
        try:
            data = channel.recv(1024)
            if not data:
                break
            char = data.decode("utf-8", errors="ignore")
            if char in ("\r", "\n"):
                command = command_buffer.strip()
                if command:
                    log_event("ssh_command", client_ip, 2222, {"command": command})
                    alert(client_ip, "SSH-SHELL", f"Command executed: {command}")
                    response = FAKE_COMMANDS.get(command, f"bash: {command}: command not found\n")
                    channel.send("\r\n" + response + "admin@prod-server-01:~$ ")
                else:
                    channel.send("\r\nadmin@prod-server-01:~$ ")
                command_buffer = ""
            elif char == "\x7f":  # backspace
                if command_buffer:
                    command_buffer = command_buffer[:-1]
                    channel.send("\b \b")
            elif char == "\x03":  # ctrl+c
                command_buffer = ""
                channel.send("^C\r\nadmin@prod-server-01:~$ ")
            else:
                command_buffer += char
                channel.send(char)
        except Exception:
            break
    channel.close()


def handle_client(client_sock, client_ip):
    transport = paramiko.Transport(client_sock)
    transport.local_version = FAKE_BANNER
    transport.add_server_key(HOST_KEY)
    server = FakeSSHServer(client_ip)
    try:
        transport.start_server(server=server)
        channel = transport.accept(20)
        if channel is None:
            return
        server.event.wait(10)
        fake_shell(channel, client_ip)
    except Exception as e:
        log_event("ssh_error", client_ip, 2222, {"error": str(e)})
    finally:
        transport.close()


def start_ssh_honeypot(port=2222):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(100)
    print(f"[SSH Honeypot] Listening on port {port}")
    while True:
        client, addr = sock.accept()
        t = threading.Thread(target=handle_client, args=(client, addr[0]))
        t.daemon = True
        t.start()