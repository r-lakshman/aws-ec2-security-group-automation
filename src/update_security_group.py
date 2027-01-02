
import logging
import ipaddress
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

import boto3
from botocore.exceptions import ClientError

from src.config_loader import load_config


# ==================================================
# PROJECT CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "automation.log"

LOG_DIR.mkdir(parents=True, exist_ok=True)

MANAGED_RULE_DESCRIPTION = "Managed-By: AWS-EC2-IP-Automation"

SSH_PORT = 22
SSH_PROTOCOL = "tcp"


# ==================================================
# LOGGING CONFIGURATION
# ==================================================

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger(__name__)


# ==================================================
# AWS EC2 CLIENT
# ==================================================

def get_ec2_client():
    """Create an AWS EC2 client using project configuration."""

    config = load_config()

    return boto3.client(
        "ec2",
        region_name=config["aws_region"]
    )


# ==================================================
# PUBLIC IP DETECTION
# ==================================================

def validate_public_ipv4(address):
    """Validate and return a globally routable IPv4 address."""

    parsed_address = ipaddress.IPv4Address(address)

    if not parsed_address.is_global:
        raise ipaddress.AddressValueError(
            "Address is not globally routable"
        )

    return str(parsed_address)


def get_public_ip():
    """Detect the public IPv4 address using ipify."""

    try:
        with urlopen("https://api.ipify.org", timeout=10) as response:
            public_ip = response.read().decode("utf-8").strip()

        public_ip = validate_public_ipv4(public_ip)

        logger.info("Detected public IPv4 address: %s", public_ip)

        return public_ip

    except Exception as error:
        logger.exception("Unable to detect public IP.")

        raise RuntimeError(
            f"Unable to detect public IP: {error}"
        ) from error


def get_ssh_client_ip():
    """Extract the SSH client's IPv4 address from SSH_CONNECTION."""

    ssh_connection = os.environ.get("SSH_CONNECTION")

    if not ssh_connection:
        logger.info("SSH_CONNECTION environment variable not found.")
        return None

    try:
        client_ip = ssh_connection.split()[0]

        client_ip = validate_public_ipv4(client_ip)

        logger.info("Detected SSH client IP: %s", client_ip)

        return client_ip

    except (IndexError, ipaddress.AddressValueError):
        logger.warning("Invalid SSH_CONNECTION value.")
        return None


def get_client_ip():
    """Detect SSH client IP, falling back to public IP."""

    client_ip = get_ssh_client_ip()

    if client_ip:
        return client_ip

    logger.info("Using public IP detection fallback.")

    return get_public_ip()


# ==================================================
# SECURITY GROUP RETRIEVAL
# ==================================================

def get_security_group():
    """Retrieve the configured EC2 Security Group."""

    config = load_config()
    ec2 = get_ec2_client()

    security_group_id = config["security_group_id"]

    try:
        response = ec2.describe_security_groups(
            GroupIds=[security_group_id]
        )

        security_groups = response.get("SecurityGroups", [])

        if not security_groups:
            raise RuntimeError(
                f"Security Group not found: {security_group_id}"
            )

        logger.info(
            "Retrieved Security Group: %s",
            security_group_id
        )

        return security_groups[0]

    except ClientError as error:
        logger.exception(
            "Unable to retrieve Security Group: %s",
            security_group_id
        )

        raise RuntimeError(
            f"Unable to retrieve Security Group: {error}"
        ) from error


# ==================================================
# CHECK SSH RULE
# ==================================================

def check_ip_in_security_group(security_group, current_ip):
    """Check whether the current IPv4 address has SSH access."""

    current_cidr = f"{current_ip}/32"

    for permission in security_group.get("IpPermissions", []):

        if (
            permission.get("IpProtocol") != SSH_PROTOCOL
            or permission.get("FromPort") != SSH_PORT
            or permission.get("ToPort") != SSH_PORT
        ):
            continue

        for ip_range in permission.get("IpRanges", []):

            if ip_range.get("CidrIp") == current_cidr:
                return True

    return False


# ==================================================
# GET PROJECT-MANAGED SSH RULES
# ==================================================

def get_managed_ssh_rules(security_group):
    """Return only SSH rules managed by this project."""

    managed_rules = []

    for permission in security_group.get("IpPermissions", []):

        if (
            permission.get("IpProtocol") != SSH_PROTOCOL
            or permission.get("FromPort") != SSH_PORT
            or permission.get("ToPort") != SSH_PORT
        ):
            continue

        for ip_range in permission.get("IpRanges", []):

            description = ip_range.get("Description", "")
            cidr = ip_range.get("CidrIp")

            if (
                description == MANAGED_RULE_DESCRIPTION
                and cidr
            ):
                managed_rules.append({
                    "CidrIp": cidr,
                    "IpProtocol": SSH_PROTOCOL,
                    "FromPort": SSH_PORT,
                    "ToPort": SSH_PORT
                })

    return managed_rules


# ==================================================
# ADD SSH RULE
# ==================================================

def add_ssh_rule(security_group_id, current_ip):
    """Add an SSH rule for the current IPv4 address."""

    ec2 = get_ec2_client()

    current_cidr = f"{current_ip}/32"

    try:
        ec2.authorize_security_group_ingress(
            GroupId=security_group_id,
            IpPermissions=[
                {
                    "IpProtocol": SSH_PROTOCOL,
                    "FromPort": SSH_PORT,
                    "ToPort": SSH_PORT,
                    "IpRanges": [
                        {
                            "CidrIp": current_cidr,
                            "Description": MANAGED_RULE_DESCRIPTION
                        }
                    ]
                }
            ]
        )

        logger.info("Added managed SSH rule: %s", current_cidr)

        print(f"Added SSH access for {current_cidr}")

    except ClientError as error:

        error_code = error.response.get(
            "Error", {}
        ).get("Code")

        if error_code == "InvalidPermission.Duplicate":

            logger.info(
                "SSH rule already exists: %s",
                current_cidr
            )

            print(f"SSH access already exists for {current_cidr}")

            return

        logger.exception(
            "Failed to add SSH rule: %s",
            current_cidr
        )

        raise RuntimeError(
            f"Unable to add SSH rule for {current_cidr}: {error}"
        ) from error


# ==================================================
# UPDATE SSH RULE
# ==================================================

def update_ssh_rule(security_group, current_ip):
    """Ensure the current IP has SSH access."""

    if check_ip_in_security_group(security_group, current_ip):

        logger.info(
            "SSH access already exists for %s/32",
            current_ip
        )

        print(f"SSH access already exists for {current_ip}/32")

        return

    print(f"Adding SSH access for {current_ip}/32")

    add_ssh_rule(
        security_group["GroupId"],
        current_ip
    )


# ==================================================
# REMOVE STALE PROJECT-MANAGED SSH RULES
# ==================================================

def remove_stale_ssh_rules(security_group, current_ip):
    """Remove outdated SSH rules managed by this project."""

    ec2 = get_ec2_client()

    security_group_id = security_group["GroupId"]

    current_cidr = f"{current_ip}/32"

    managed_rules = get_managed_ssh_rules(security_group)

    for rule in managed_rules:

        old_cidr = rule["CidrIp"]

        if old_cidr == current_cidr:

            logger.info(
                "Keeping current SSH rule: %s",
                old_cidr
            )

            continue

        try:
            ec2.revoke_security_group_ingress(
                GroupId=security_group_id,
                IpPermissions=[
                    {
                        "IpProtocol": SSH_PROTOCOL,
                        "FromPort": SSH_PORT,
                        "ToPort": SSH_PORT,
                        "IpRanges": [
                            {
                                "CidrIp": old_cidr
                            }
                        ]
                    }
                ]
            )

            logger.info(
                "Removed stale managed SSH rule: %s",
                old_cidr
            )

            print(f"Removed stale SSH rule: {old_cidr}")

        except ClientError as error:

            logger.exception(
                "Failed to remove stale SSH rule: %s",
                old_cidr
            )

            raise RuntimeError(
                f"Unable to remove stale SSH rule {old_cidr}: {error}"
            ) from error


# ==================================================
# MAIN AUTOMATION WORKFLOW
# ==================================================

if __name__ == "__main__":

    start_time = datetime.now(timezone.utc)

    try:
        # Step 1: Load and validate configuration
        config = load_config()

        logger.info(
            "Starting AWS Security Group IP automation."
        )

        # Step 2: Detect current client IP
        current_ip = get_client_ip()

        print(f"Current client IP: {current_ip}")

        logger.info(
            "Detected client IP: %s",
            current_ip
        )

        # Step 3: Retrieve Security Group
        security_group = get_security_group()

        print(
            f"Security Group: {security_group['GroupId']}"
        )

        # Step 4: Add current IP if missing
        update_ssh_rule(
            security_group,
            current_ip
        )

        # Step 5: Retrieve fresh Security Group data
        security_group = get_security_group()

        # Step 6: Verify current IP rule exists
        if not check_ip_in_security_group(
            security_group,
            current_ip
        ):

            raise RuntimeError(
                "Current SSH IP rule could not be verified. "
                "Stale rule cleanup has been stopped."
            )

        logger.info(
            "Verified current SSH access for %s/32",
            current_ip
        )

        print("Current SSH access verified.")

        # Step 7: Remove stale project-managed SSH rules
        remove_stale_ssh_rules(
            security_group,
            current_ip
        )

        print(
            "Security Group automation completed successfully."
        )

        logger.info(
            "Security Group automation completed successfully."
        )

    except (RuntimeError, FileNotFoundError, ValueError) as error:

        logger.exception(
            "Automation failed: %s",
            error
        )

        print(f"ERROR: {error}")

        raise SystemExit(1)

    except Exception:

        logger.exception(
            "Unexpected automation error."
        )

        print("ERROR: Unexpected automation error.")

        raise SystemExit(1)

    finally:

        duration = datetime.now(timezone.utc) - start_time

        logger.info(
            "Execution duration: %.2f seconds",
            duration.total_seconds()
        )
