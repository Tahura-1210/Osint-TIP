# collectors/virustotal.py
import requests
from config.config import VT_API_KEY

def get_ip_report(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()  # raises on 4xx/5xx
        return response.json()
    except requests.exceptions.HTTPError as e:
        print(f"[VirusTotal] HTTP error for {ip}: {e}")
    except requests.exceptions.Timeout:
        print(f"[VirusTotal] Timeout for {ip}")
    except requests.exceptions.RequestException as e:
        print(f"[VirusTotal] Request failed: {e}")
    
    return {}  # always return dict, never None