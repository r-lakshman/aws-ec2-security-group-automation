import ipaddress
from urllib.request import urlopen


def get_public_ip():
    """
    Detect the current public IPv4 address.
    """

    try:
        with urlopen("https://api.ipify.org", timeout=10) as response:
            public_ip = response.read().decode("utf-8").strip()

        # Validate IPv4 address
        ipaddress.IPv4Address(public_ip)

        return public_ip

    except Exception as error:
        raise RuntimeError(
            f"Unable to detect public IP: {error}"
        ) from error


if __name__ == "__main__":
    try:
        ip = get_public_ip()

        print(f"Detected public IP: {ip}")
        print(f"CIDR notation: {ip}/32")

    except RuntimeError as error:
        print(error)
