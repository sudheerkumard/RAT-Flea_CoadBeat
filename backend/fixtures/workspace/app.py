"""Synthetic payments service used by the authorised CoadBeat demo workspace."""
import requests

API_BASE_URL = "https://status.example.invalid"


def fetch_status(url: str = API_BASE_URL) -> dict:
    """Fetch a status document from an upstream service."""
    response = requests.get(url, timeout=5, verify=False)
    response.raise_for_status()
    return {"service": "payments-api", "upstream_status": response.status_code}


if __name__ == "__main__":
    print(fetch_status())
