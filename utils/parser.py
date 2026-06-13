import ipaddress as _ipaddress

_BENIGN_RANGES = [
    "8.8.8.0/24", "8.8.4.0/24",        # Google DNS
    "1.1.1.0/24", "1.0.0.0/24",         # Cloudflare DNS
    "9.9.9.0/24",                        # Quad9
    "208.67.222.0/24", "208.67.220.0/24", # OpenDNS
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
    "127.0.0.0/8", "169.254.0.0/16",    # Loopback / link-local
    "104.16.0.0/12",                     # Cloudflare CDN
    "13.32.0.0/15", "205.251.192.0/19", # AWS CloudFront
]
_BENIGN_NETWORKS = [_ipaddress.ip_network(r, strict=False) for r in _BENIGN_RANGES]
BENIGN_SCORE_CAP = 5

def is_benign_ip(ip: str) -> bool:
    try:
        addr = _ipaddress.ip_address(ip)
        return any(addr in net for net in _BENIGN_NETWORKS)
    except ValueError:
        return False


def get_score_explanation(breakdown: dict, threat_score: int) -> list:
    explanations = []

    vt = breakdown.get("virustotal", 0)
    explanations.append({
        "source": "VirusTotal", "points": vt,
        "reason": f"Flagged by ~{round(vt/40*100)}% of AV engines" if vt > 0 else "No engines flagged this IP",
        "verdict": "malicious" if vt > 0 else "clean"
    })

    abuse = breakdown.get("abuseipdb", 0)
    explanations.append({
        "source": "AbuseIPDB", "points": abuse,
        "reason": f"Community abuse confidence: ~{round(abuse/0.25)}%" if abuse > 0 else "No abuse reports found",
        "verdict": "malicious" if abuse > 0 else "clean"
    })

    shodan = breakdown.get("shodan", 0)
    explanations.append({
        "source": "Shodan", "points": shodan,
        "reason": f"{round(shodan/5)} high-risk port(s) exposed (RDP/SMB/MySQL)" if shodan > 0 else "No high-risk ports detected",
        "verdict": "suspicious" if shodan > 0 else "clean"
    })

    otx = breakdown.get("otx", 0)
    explanations.append({
        "source": "OTX AlienVault", "points": otx,
        "reason": f"Appears in {round(otx/3)} threat pulse(s)" if otx > 0 else "Not found in any OTX pulses",
        "verdict": "malicious" if otx > 0 else "clean"
    })

    ipsum = breakdown.get("ipsum", 0)
    explanations.append({
        "source": "abuse.ch / IPsum", "points": ipsum,
        "reason": "Listed on abuse.ch blocklist" if ipsum > 0 else "Not on any abuse.ch blocklist",
        "verdict": "malicious" if ipsum > 0 else "clean"
    })

    return explanations




def calculate_threat_score(vt_data, abuse_data, shodan_data, otx_data=None, abusech_data=None, ip: str = ""):
    score = 0
    breakdown = {}

    # VirusTotal (max 40 points)
    if vt_data:
        stats = vt_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total_engines = sum(stats.values()) or 1
        vt_ratio = (malicious + suspicious) / total_engines
        vt_score = round(vt_ratio * 40)
        score += vt_score
        breakdown["virustotal"] = vt_score

    # AbuseIPDB (max 25 points)
    if abuse_data:
        abuse_confidence = abuse_data.get("data", {}).get("abuseConfidenceScore", 0)
        abuse_score = round(abuse_confidence * 0.25)
        score += abuse_score
        breakdown["abuseipdb"] = abuse_score

    # Shodan — risky open ports (max 15 points)
    if shodan_data and "ports" in shodan_data:
        high_risk_ports = {22, 23, 3389, 445, 1433, 3306}
        open_ports = set(shodan_data.get("ports", []))
        risky = len(open_ports & high_risk_ports)
        shodan_score = min(risky * 5, 15)
        score += shodan_score
        breakdown["shodan"] = shodan_score

    # OTX — pulse count (max 15 points)
    if otx_data:
        pulse_count = otx_data.get("pulse_info", {}).get("count", 0)
        otx_score = min(pulse_count * 3, 15)
        score += otx_score
        breakdown["otx"] = otx_score

    # IPsum — blocklist hit count (max 5 points)
    if abusech_data:
        threat_count = abusech_data.get("threat_count", 0)
        abusech_score = min(threat_count * 1, 5)
        score += abusech_score
        breakdown["ipsum"] = abusech_score

    total = min(score, 100)
    if ip and is_benign_ip(ip):
        total = min(total, BENIGN_SCORE_CAP)
        breakdown["_benign_capped"] = Trues
    return {"total": total, "breakdown": breakdown} # ← THIS WAS MISSING


def sanitize_data(data):
    if isinstance(data, dict):
        return {k: sanitize_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(v) for v in data]
    elif isinstance(data, int):
        if data > 9223372036854775807:
            return str(data)
        return data
    return data