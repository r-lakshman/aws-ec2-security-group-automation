
import json
import re
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_FILE = BASE_DIR / "config.json"


def load_config():
    """Load and validate the AWS project configuration."""

    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as file:
            config = json.load(file)

    except FileNotFoundError as error:
        raise FileNotFoundError(
            f"Configuration file not found: {CONFIG_FILE}"
        ) from error

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON in configuration file: {error}"
        ) from error

    if not isinstance(config, dict):
        raise ValueError("Configuration must contain a JSON object.")

    required_fields = ["aws_region", "security_group_id"]

    for field in required_fields:
        value = config.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"Missing or invalid configuration field: {field}"
            )

    aws_region = config["aws_region"].strip()
    security_group_id = config["security_group_id"].strip()

    if not re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-\d+", aws_region):
        raise ValueError("Invalid AWS region format.")

    if not re.fullmatch(r"sg-[0-9a-fA-F]{8,17}", security_group_id):
        raise ValueError("Invalid AWS Security Group ID format.")

    return {
        "aws_region": aws_region,
        "security_group_id": security_group_id
    }

