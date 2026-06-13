# MITRE ATT&CK label-to-technique mapping
# Based on MITRE ATT&CK Enterprise Framework v14

MITRE_MAPPING = {
    # Reconnaissance
    "scanning":                  {"id": "T1046",     "name": "Network Service Discovery",        "tactic": "Discovery"},
    "probing":                   {"id": "T1595",     "name": "Active Scanning",                  "tactic": "Reconnaissance"},
    "webscan":                   {"id": "T1595.002", "name": "Vulnerability Scanning",            "tactic": "Reconnaissance"},
    "webscanner":                {"id": "T1595.002", "name": "Vulnerability Scanning",            "tactic": "Reconnaissance"},

    # Credential Access
    "bruteforce":                {"id": "T1110",     "name": "Brute Force",                      "tactic": "Credential Access"},
    "brute-force":               {"id": "T1110",     "name": "Brute Force",                      "tactic": "Credential Access"},
    "credential-stuffing":       {"id": "T1110.004", "name": "Credential Stuffing",              "tactic": "Credential Access"},
    "password-spraying":         {"id": "T1110.003", "name": "Password Spraying",                "tactic": "Credential Access"},

    # Command and Control
    "malicious-activity":        {"id": "T1071",     "name": "Application Layer Protocol",       "tactic": "Command and Control"},
    "c2":                        {"id": "T1071",     "name": "Application Layer Protocol",       "tactic": "Command and Control"},
    "botnet":                    {"id": "T1583.005", "name": "Botnet",                           "tactic": "Resource Development"},
    "tor-exit-node":             {"id": "T1090.003", "name": "Multi-hop Proxy",                  "tactic": "Command and Control"},
    "tor-exit-nodes":            {"id": "T1090.003", "name": "Multi-hop Proxy",                  "tactic": "Command and Control"},
    "tor-guard-nodes":           {"id": "T1090.003", "name": "Multi-hop Proxy",                  "tactic": "Command and Control"},
    "anonymization_network":     {"id": "T1090",     "name": "Proxy",                            "tactic": "Command and Control"},
    "proxy":                     {"id": "T1090",     "name": "Proxy",                            "tactic": "Command and Control"},
    "vpn":                       {"id": "T1090.002", "name": "External Proxy",                   "tactic": "Command and Control"},

    # Exfiltration
    "data-exfiltration":         {"id": "T1041",     "name": "Exfiltration Over C2 Channel",     "tactic": "Exfiltration"},
    "exfiltration":              {"id": "T1041",     "name": "Exfiltration Over C2 Channel",     "tactic": "Exfiltration"},

    # Initial Access
    "phishing":                  {"id": "T1566",     "name": "Phishing",                         "tactic": "Initial Access"},
    "spam":                      {"id": "T1566.002", "name": "Spearphishing Link",               "tactic": "Initial Access"},
    "web-app-attack":            {"id": "T1190",     "name": "Exploit Public-Facing Application","tactic": "Initial Access"},
    "exploit":                   {"id": "T1190",     "name": "Exploit Public-Facing Application","tactic": "Initial Access"},
    "sql-injection":             {"id": "T1190",     "name": "Exploit Public-Facing Application","tactic": "Initial Access"},

    # Discovery
    "port-scan":                 {"id": "T1046",     "name": "Network Service Discovery",        "tactic": "Discovery"},
    "network-scan":              {"id": "T1046",     "name": "Network Service Discovery",        "tactic": "Discovery"},

    # Impact
    "ddos":                      {"id": "T1498",     "name": "Network Denial of Service",        "tactic": "Impact"},
    "dos":                       {"id": "T1498",     "name": "Network Denial of Service",        "tactic": "Impact"},

    # Abuse
    "abuse-reported":            {"id": "T1071",     "name": "Application Layer Protocol",       "tactic": "Command and Control"},
    "blocklist-listed":          {"id": "T1090",     "name": "Proxy",                            "tactic": "Command and Control"},
    "threat-intelligence-reported": {"id": "T1071", "name": "Application Layer Protocol",       "tactic": "Command and Control"},
}


def map_mitre_techniques(labels):
    """
    Given a list of labels, return all matching MITRE ATT&CK techniques.
    Deduplicates by technique ID so the same technique isn't listed twice.
    """
    seen_ids = set()
    techniques = []

    for label in labels:
        # Normalize label for matching
        normalized = label.lower().strip().replace(" ", "-")
        match = MITRE_MAPPING.get(normalized)

        if match and match["id"] not in seen_ids:
            seen_ids.add(match["id"])
            techniques.append({
                "id":     match["id"],
                "name":   match["name"],
                "tactic": match["tactic"],
                "url":    f"https://attack.mitre.org/techniques/{match['id'].replace('.', '/')}/"
            })

    return techniques


def get_primary_tactic(techniques):
    """
    Returns the most prominent tactic from the matched techniques.
    Priority order mirrors the ATT&CK kill chain.
    """
    priority = [
        "Reconnaissance", "Resource Development", "Initial Access",
        "Execution", "Persistence", "Privilege Escalation",
        "Defense Evasion", "Credential Access", "Discovery",
        "Lateral Movement", "Collection", "Command and Control",
        "Exfiltration", "Impact"
    ]

    found_tactics = {t["tactic"] for t in techniques}

    for tactic in priority:
        if tactic in found_tactics:
            return tactic

    return "Unknown"