import logging
import colorlog
import json
import os
from datetime import datetime

# Create logs directory
os.makedirs("logs", exist_ok=True)

# Console handler with colors
handler = colorlog.StreamHandler()
handler.setFormatter(colorlog.ColoredFormatter(
    "%(log_color)s%(asctime)s [%(levelname)s] %(message)s",
    log_colors={
        "DEBUG": "cyan",
        "INFO": "green",
        "WARNING": "yellow",
        "ERROR": "red",
        "CRITICAL": "bold_red",
    }
))

# File handler
file_handler = logging.FileHandler("logs/honeypot.log")
file_handler.setFormatter(logging.Formatter(
    "%(asctime)s [%(levelname)s] %(message)s"
))

# Setup logger
logger = logging.getLogger("honeypot")
logger.setLevel(logging.DEBUG)
logger.addHandler(handler)
logger.addHandler(file_handler)


def log_event(event_type: str, ip: str, port: int, data: dict):
    """Log a honeypot event to console, file and JSONL."""
    entry = {
        "timestamp": datetime.utcnow().isoformat(),
        "event": event_type,
        "ip": ip,
        "port": port,
        **data
    }
    logger.info(json.dumps(entry))
    # Append to JSONL file for dashboard
    try:
        with open("logs/events.jsonl", "a") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception as e:
        logger.error(f"Failed to write event: {e}")