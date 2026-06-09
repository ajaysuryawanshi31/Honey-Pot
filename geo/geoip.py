import requests
import socket
import yaml
import os

# Load config
with open("config.yaml") as f:
    config = yaml.safe_load(f)

DATACENTER_KEYWORDS = [
    "amazon", "aws", "digitalocean", "google", "microsoft",
    "azure", "linode", "vultr", "ovh", "hetzner", "tor-exit",
    "cloudflare", "fastly", "akamai"
]


def get_geo(ip: str) -> dict:
    """Fetch geolocation and ISP info for an IP address."""
    try:
        token = config["geo"].get("ipinfo_token", "")
        if token and token != "YOUR_IPINFO_TOKEN":
            url = f"https://ipinfo.io/{ip}/json?token={token}"
        else:
            url = f"https://ipinfo.io/{ip}/json"

        res = requests.get(url, timeout=5)
        data = res.json()

        org = data.get("org", "")
        return {
            "city":          data.get("city", ""),
            "region":        data.get("region", ""),
            "country":       data.get("country", ""),
            "org":           org,
            "timezone":      data.get("timezone", ""),
            "loc":           data.get("loc", ""),
            "hostname":      data.get("hostname", ""),
            "is_datacenter": is_datacenter(org)
        }
    except Exception as e:
        return {
            "city": "", "region": "", "country": "",
            "org": "", "timezone": "", "loc": "",
            "hostname": "", "is_datacenter": False,
            "geo_error": str(e)
        }


def reverse_dns(ip: str) -> str:
    """Reverse DNS lookup for an IP address."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def is_datacenter(org: str) -> bool:
    """Check if IP belongs to a known datacenter or VPN provider."""
    org_lower = org.lower()
    return any(kw in org_lower for kw in DATACENTER_KEYWORDS)


def check_abuseipdb(ip: str, api_key: str) -> dict:
    """Check if IP is reported malicious on AbuseIPDB."""
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        res = requests.get(url, headers=headers, params=params, timeout=5)
        d = res.json().get("data", {})
        return {
            "abuse_score":   d.get("abuseConfidenceScore", 0),
            "total_reports": d.get("totalReports", 0),
            "last_reported": d.get("lastReportedAt", "")
        }
    except Exception:
        return {
            "abuse_score": 0,
            "total_reports": 0,
            "last_reported": ""
        }