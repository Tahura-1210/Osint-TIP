import sys
import ipaddress

from collectors.virustotal import get_ip_report as vt_report
from collectors.abuseipdb import get_ip_report as abuse_report
from collectors.shodan import get_ip_report as shodan_report
from collectors.otx import get_ip_report as otx_report
from collectors.abusech import get_ip_report as ipsum_report

from utils.parser import calculate_threat_score, sanitize_data
from utils.normalizer import normalize_to_stix
from database.mongo import upsert_indicator

from integrations.siem import SIEMRouter


def collect_safe(fn, source_name: str) -> dict:
    """Run a collector and return empty dict on failure."""
    try:
        return fn()
    except Exception as e:
        print(f"[WARN] {source_name} collector failed: {e}")
        return {}


def validate_ip(ip: str) -> None:
    """Validate that the input is a proper IP address. Exits on failure."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print(f"[ERROR] Invalid IP address: {ip!r}")
        sys.exit(1)


def main():
    ip = sys.argv[1] if len(sys.argv) > 1 else "185.220.101.1"

    # ── Validate input ────────────────────────────────────────────────────────
    validate_ip(ip)

    print(f"Collecting threat intelligence for: {ip}")

    # ── Collect (failures are non-fatal) ─────────────────────────────────────
    vt_data     = collect_safe(lambda: vt_report(ip),     "VirusTotal")
    abuse_data  = collect_safe(lambda: abuse_report(ip),  "AbuseIPDB")
    shodan_data = collect_safe(lambda: shodan_report(ip), "Shodan")
    otx_data    = collect_safe(lambda: otx_report(ip),    "OTX")
    ipsum_data  = collect_safe(lambda: ipsum_report(ip),  "abuse.ch")

    # ── Score + sanitize ──────────────────────────────────────────────────────
    threat_score = calculate_threat_score(
        vt_data, abuse_data, shodan_data, otx_data, ipsum_data
    )

    clean_vt     = sanitize_data(vt_data)
    clean_abuse  = sanitize_data(abuse_data)
    clean_shodan = sanitize_data(shodan_data)
    clean_otx    = sanitize_data(otx_data)
    clean_ipsum  = sanitize_data(ipsum_data)

    # ── Normalize to STIX 2.1 ────────────────────────────────────────────────
    document = normalize_to_stix(
        ip, clean_vt, clean_abuse, clean_shodan,
        clean_otx, clean_ipsum, threat_score
    )

    upsert_indicator(document)
    
    # ── Fetch back from MongoDB to get _id and confirm storage ───────────────
    from database.mongo import collection
    stored = collection.find_one({"ip": ip})
    if stored:
        document = stored
        document["_id"] = str(document["_id"])

    print("Data stored in MongoDB")
    print(f"Threat Score    : {document['threat_score']}/100")
    print(f"Confidence      : {document['confidence']}/100")
    print(f"Primary Tactic  : {document['primary_tactic']}")
    print(f"MITRE Techniques: {len(document['mitre_techniques'])} mapped")
    for t in document['mitre_techniques']:
        print(f"  [{t['id']}] {t['name']} — {t['tactic']}")
    print(f"Labels          : {', '.join(document['labels'])}")
    print(f"Breakdown       : {document['score_breakdown']}")
    print(f"STIX ID         : {document['id']}")

    # ── SIEM forward (connection always closed, even on error) ────────────────
    router = SIEMRouter()
    try:
        result = router.route(document)
        splunk_ok = result.get("splunk", False)
        cef_ok    = result.get("cef",    False)
        if result.get("forwarded"):
            print(f"SIEM Forward    : Splunk={'✓' if splunk_ok else '✗'}  CEF={'✓' if cef_ok else '✗'}")
        else:
            print(f"SIEM Forward    : skipped (score {document['threat_score']} below threshold)")
    finally:
        router.close()


if __name__ == "__main__":
    main()