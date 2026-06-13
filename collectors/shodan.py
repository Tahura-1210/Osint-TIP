import shodan
from config.config import SHODAN_API_KEY

def get_ip_report(ip):
    try:
        api = shodan.Shodan(SHODAN_API_KEY)
        return api.host(ip)
    except shodan.APIError as e:
        print(f"[Shodan] API error for {ip}: {e}")
    except Exception as e:
        print(f"[Shodan] Unexpected error for {ip}: {e}")

    return {}