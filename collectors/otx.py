import requests
from config.config import OTX_API_KEY

def get_ip_report(ip):
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    headers = {"X-OTX-API-KEY": OTX_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.HTTPError as e:
        print(f"[OTX] HTTP error for {ip}: {e}")
    except requests.exceptions.Timeout:
        print(f"[OTX] Timeout for {ip}")
    except requests.exceptions.RequestException as e:
        print(f"[OTX] Request failed: {e}")

    return {}