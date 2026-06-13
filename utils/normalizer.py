import uuid
import hashlib
import json
from datetime import datetime, timezone, timedelta
from utils.mitre import map_mitre_techniques, get_primary_tactic


TTL_DAYS = 30


def generate_stix_id():
    return f"indicator--{uuid.uuid4()}"


def generate_indicator_hash(ip, labels, threat_score_total):
    """
    SHA-256 fingerprint of the indicator's core identity.
    Same IP + same labels + same score = duplicate, skip update.
    """
    fingerprint = {
        "ip":           ip,
        "labels":       sorted(labels),
        "threat_score": threat_score_total
    }
    raw = json.dumps(fingerprint, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


def extract_labels(vt_data, abuse_data, otx_data, ipsum_data):
    """Derive human-readable threat labels from raw data."""
    labels = []

    # VirusTotal labels
    if vt_data:
        stats = vt_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        if stats.get("malicious", 0) > 0:
            labels.append("malicious-activity")

    # AbuseIPDB labels
    if abuse_data:
        abuse_info = abuse_data.get("data", {})
        score = abuse_info.get("abuseConfidenceScore", 0)
        if score > 50:
            labels.append("abuse-reported")
        categories = abuse_info.get("usageType", "")
        if "Tor" in str(categories):
            labels.append("tor-exit-node")

    # OTX labels — extract tags from pulses
    if otx_data:
        pulse_info = otx_data.get("pulse_info", {})
        if pulse_info.get("count", 0) > 0:
            labels.append("threat-intelligence-reported")
        for pulse in pulse_info.get("pulses", [])[:5]:
            for tag in pulse.get("tags", []):
                # Split comma-joined tags and clean each one
                for part in tag.split(","):
                    tag_clean = part.strip().lower().replace(" ", "-")
                    if tag_clean and tag_clean not in labels:
                        labels.append(tag_clean)

    # IPsum label
    if ipsum_data and ipsum_data.get("found"):
        labels.append("blocklist-listed")

    return list(set(labels)) if labels else ["unknown"]


def calculate_confidence(threat_score, source_count):
    """
    Confidence = how sure we are the score is accurate.
    Based on how many sources confirmed the threat.
    """
    source_weight = (source_count / 5) * 40
    score_weight  = threat_score * 0.60
    return min(round(source_weight + score_weight), 100)


def normalize_to_stix(ip, vt_data, abuse_data, shodan_data,
                       otx_data, ipsum_data, threat_score):
    """
    Convert raw collector data into a STIX 2.1-style document.
    Stores both normalized fields and raw data for full traceability.
    """

    # Count how many sources actually returned data
    sources = [vt_data, abuse_data, shodan_data, otx_data, ipsum_data]
    source_count = sum(1 for s in sources if s and s != {"found": False, "ip": ip, "threat_count": 0})

    labels     = extract_labels(vt_data, abuse_data, otx_data, ipsum_data)
    confidence = calculate_confidence(threat_score["total"], source_count)

    # MITRE ATT&CK mapping
    mitre_techniques = map_mitre_techniques(labels)
    primary_tactic   = get_primary_tactic(mitre_techniques)

    # Enrich with Shodan infrastructure info
    infrastructure = {}
    if shodan_data:
        infrastructure = {
            "ports":     shodan_data.get("ports", []),
            "country":   shodan_data.get("country_name", "unknown"),
            "org":       shodan_data.get("org", "unknown"),
            "os":        shodan_data.get("os", "unknown"),
            "hostnames": shodan_data.get("hostnames", [])
        }

    now = datetime.now(timezone.utc).isoformat()

    stix_document = {
        # STIX 2.1 core fields
        "type":         "indicator",
        "spec_version": "2.1",
        "id":           generate_stix_id(),

        # Indicator fields
        "ip":           ip,
        "pattern":      f"[ipv4-addr:value = '{ip}']",
        "pattern_type": "stix",
        "valid_from":   now,

        # Threat context
        "threat_score":    threat_score["total"],
        "score_breakdown": threat_score["breakdown"],
        "confidence":      confidence,
        "labels":          labels,

        # MITRE ATT&CK
        "mitre_techniques": mitre_techniques,
        "primary_tactic":   primary_tactic,

        # Infrastructure context (from Shodan)
        "infrastructure": infrastructure,

        # Source coverage
        "sources_queried":  ["virustotal", "abuseipdb", "shodan", "otx", "ipsum"],
        "sources_returned": source_count,

        # Deduplication + TTL
        "indicator_hash": generate_indicator_hash(ip, labels, threat_score["total"]),
        "expires_at":     (datetime.now(timezone.utc) + timedelta(days=TTL_DAYS)).isoformat(),
        "is_expired":     False,

        # Raw data preserved for traceability
        "raw": {
            "virustotal": vt_data,
            "abuseipdb":  abuse_data,
            "shodan":     shodan_data,
            "otx":        otx_data,
            "ipsum":      ipsum_data
        },

        # Timestamps
        "collected_at": now,
        "last_updated": now
    }

    return stix_document