import requests
from config.config import ABUSEIPDB_API_KEY

def get_ip_report(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.HTTPError as e:
        print(f"[AbuseIPDB] HTTP error for {ip}: {e}")
    except requests.exceptions.Timeout:
        print(f"[AbuseIPDB] Timeout for {ip}")
    except requests.exceptions.RequestException as e:
        print(f"[AbuseIPDB] Request failed: {e}")

    return {}