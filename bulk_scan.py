"""
bulk_scan.py — batch IP scanner
Reads IPs from a .txt file, scans each with rate-limit protection,
then routes all high/critical IOCs to SIEM in a single batch call.
"""

import os
import time
import logging

from dotenv import load_dotenv
load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

from collectors.virustotal import get_ip_report as vt_report
from collectors.abuseipdb  import get_ip_report as abuse_report
from collectors.shodan     import get_ip_report as shodan_report
from collectors.otx        import get_ip_report as otx_report
from collectors.abusech    import get_ip_report as ipsum_report

from utils.parser     import calculate_threat_score, sanitize_data
from utils.normalizer import normalize_to_stix
from database.mongo   import upsert_indicator

from integrations.siem import SIEMRouter          # NEW

IP_FILE    = os.getenv("BULK_IP_FILE",    "ips.txt")
RATE_LIMIT = float(os.getenv("BULK_RATE_LIMIT", "1.5"))   # seconds between scans


def scan_ip(ip: str) -> dict | None:
    """Collect, score, normalise and store a single IP. Returns the document."""
    try:
        log.info(f"[Bulk] Scanning {ip}")

        vt_data     = vt_report(ip)
        abuse_data  = abuse_report(ip)
        shodan_data = shodan_report(ip)
        otx_data    = otx_report(ip)
        ipsum_data  = ipsum_report(ip)

        threat_score = calculate_threat_score(
            vt_data, abuse_data, shodan_data, otx_data, ipsum_data
        )

        document = normalize_to_stix(
            ip,
            sanitize_data(vt_data),
            sanitize_data(abuse_data),
            sanitize_data(shodan_data),
            sanitize_data(otx_data),
            sanitize_data(ipsum_data),
            threat_score,
        )

        upsert_indicator(document)
        log.info(f"[Bulk] {ip} => score={document['threat_score']} tactic={document['primary_tactic']}")
        return document

    except Exception as exc:
        log.error(f"[Bulk] Error scanning {ip}: {exc}")
        return None


def bulk_scan(ip_file: str = IP_FILE):
    with open(ip_file) as f:
        ips = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not ips:
        log.warning(f"No IPs found in {ip_file}")
        return

    log.info(f"[Bulk] Starting scan of {len(ips)} IPs from {ip_file}")

    documents = []
    for i, ip in enumerate(ips):
        doc = scan_ip(ip)
        if doc:
            documents.append(doc)
        if i < len(ips) - 1:
            time.sleep(RATE_LIMIT)

    # SIEM batch forward
    if documents:
        log.info(f"[SIEM] Running batch forward for {len(documents)} scanned IOCs...")
        router  = SIEMRouter()
        summary = router.route_batch(documents)
        router.close()
        log.info(
            f"[SIEM] Batch complete -- "
            f"{summary['forwarded']}/{summary['total']} forwarded | "
            f"Splunk: {summary['splunk']} | "
            f"CEF sent: {summary['cef_sent']}"
        )

    log.info(f"[Bulk] Done. {len(documents)}/{len(ips)} IPs processed successfully.")
    return documents


if __name__ == "__main__":
    bulk_scan()