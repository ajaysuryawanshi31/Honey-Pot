import requests
import yaml
import os

# Load config
with open("config.yaml") as f:
    config = yaml.safe_load(f)


def send_slack_alert(message: str):
    """Send alert to Slack webhook."""
    try:
        url = config["alerts"].get("webhook_url", "")
        if url and url != "https://hooks.slack.com/your/webhook":
            requests.post(url, json={"text": message}, timeout=5)
    except Exception as e:
        print(f"[Alert] Slack error: {e}")


def send_email_alert(subject: str, body: str):
    """Send alert via email (configure SMTP to enable)."""
    try:
        import smtplib
        from email.mime.text import MIMEText
        email = config["alerts"].get("email", "")
        if not email:
            return
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = "honeypot@yourdomain.com"
        msg["To"] = email
        # Uncomment and configure to enable email:
        # with smtplib.SMTP("smtp.yourprovider.com", 587) as s:
        #     s.starttls()
        #     s.login("user", "pass")
        #     s.send_message(msg)
    except Exception as e:
        print(f"[Alert] Email error: {e}")


def alert(ip: str, service: str, detail: str):
    """Main alert function called by all honeypot modules."""
    message = f"🚨 Honeypot Hit!\nService : {service}\nIP      : {ip}\nDetail  : {detail}"
    print(f"[ALERT] {service} | {ip} | {detail}")
    send_slack_alert(message)
    send_email_alert(f"Honeypot Alert - {service}", message)