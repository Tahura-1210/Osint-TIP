import requests

IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"

def get_ip_report(ip):
    try:
        response = requests.get(IPSUM_URL, timeout=15)
        response.raise_for_status()

        for line in response.text.splitlines():
            if line.startswith("#"):
                continue
            parts = line.strip().split("\t")
            if len(parts) == 2 and parts[0] == ip:
                return {
                    "found": True,
                    "ip": ip,
                    "threat_count": int(parts[1])
                }

        return {"found": False, "ip": ip, "threat_count": 0}

    except requests.exceptions.Timeout:
        print(f"[IPsum] Timeout")
    except requests.exceptions.RequestException as e:
        print(f"[IPsum] Request failed: {e}")

    return {}
