"""
integrations/siem.py
--------------------
SIEM integration for OSINT-TIP.
Exports high/critical IOCs (score >= SIEM_MIN_SCORE) to:
  - Splunk via HTTP Event Collector (HEC)
  - CEF syslog (ArcSight / QRadar) over UDP or TCP
"""

import json
import logging
import os
import socket
import time
from datetime import datetime, timezone
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()
log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
SPLUNK_HEC_URL   = os.getenv("SPLUNK_HEC_URL", "")          # e.g. https://splunk:8088
SPLUNK_HEC_TOKEN = os.getenv("SPLUNK_HEC_TOKEN", "")
SPLUNK_INDEX     = os.getenv("SPLUNK_INDEX", "threat_intel")

SIEM_SYSLOG_HOST  = os.getenv("SIEM_SYSLOG_HOST", "127.0.0.1")
SIEM_SYSLOG_PORT  = int(os.getenv("SIEM_SYSLOG_PORT", "514"))
SIEM_SYSLOG_PROTO = os.getenv("SIEM_SYSLOG_PROTO", "udp").lower()   # "udp" | "tcp"

SIEM_MIN_SCORE = int(os.getenv("SIEM_MIN_SCORE", "70"))

# CEF vendor / product / version constants
CEF_VENDOR  = "OSINT-TIP"
CEF_PRODUCT = "ThreatIntelligencePlatform"
CEF_VERSION = "1.0"


# ── Severity helpers ──────────────────────────────────────────────────────────

def score_to_splunk_severity(score: int) -> str:
    if score >= 90: return "critical"
    if score >= 70: return "high"
    if score >= 50: return "medium"
    return "low"

def score_to_cef_severity(score: int) -> int:
    """CEF severity: 0-3 low, 4-6 medium, 7-8 high, 9-10 critical."""
    if score >= 90: return 10
    if score >= 80: return 9
    if score >= 70: return 7
    if score >= 50: return 5
    return 2


# ── Splunk HEC Exporter ───────────────────────────────────────────────────────

class SplunkHECExporter:
    """
    Sends IOC events to Splunk via the HTTP Event Collector.
    Retries up to `max_retries` times with exponential backoff.
    """

    def __init__(
        self,
        hec_url: str   = SPLUNK_HEC_URL,
        token: str     = SPLUNK_HEC_TOKEN,
        index: str     = SPLUNK_INDEX,
        max_retries: int = 3,
        timeout: int   = 10,
    ):
        self.endpoint   = hec_url.rstrip("/") + "/services/collector/event"
        self.headers    = {
            "Authorization": f"Splunk {token}",
            "Content-Type":  "application/json",
        }
        self.index       = index
        self.max_retries = max_retries
        self.timeout     = timeout
        self.enabled     = bool(hec_url and token)

        if not self.enabled:
            log.warning("[Splunk] SPLUNK_HEC_URL or SPLUNK_HEC_TOKEN not set — Splunk export disabled.")

    def _build_event(self, ioc: dict) -> dict:
        """Map an IOC dict to a Splunk HEC event envelope."""
        score      = ioc.get("threat_score", 0)
        ip         = ioc.get("ip") or ioc.get("value", "unknown")
        techniques = ioc.get("mitre_techniques", [])
        labels     = ioc.get("labels", [])

        return {
            "time":       int(datetime.now(timezone.utc).timestamp()),
            "host":       ip,
            "source":     "osint-tip",
            "sourcetype": "threat:intel:ioc",
            "index":      self.index,
            "event": {
                "vendor":           CEF_VENDOR,
                "ip":               ip,
                "threat_score":     score,
                "severity":         score_to_splunk_severity(score),
                "confidence":       ioc.get("confidence", 0),
                "primary_tactic":   ioc.get("primary_tactic", "unknown"),
                "mitre_techniques": techniques,
                "technique_count":  len(techniques),
                "labels":           labels,
                "label_count":      len(labels),
                "sources_seen":     ioc.get("sources_seen", []),
                "country":          ioc.get("country", ""),
                "org":              ioc.get("org", ""),
                "open_ports":       ioc.get("open_ports", []),
                "is_expired":       ioc.get("is_expired", False),
                "stix_id":          ioc.get("stix_id", ""),
                "first_seen":       ioc.get("first_seen", ""),
                "last_seen":        ioc.get("last_seen", ""),
            }
        }

    def send(self, ioc: dict) -> bool:
        """Send a single IOC event. Returns True on success."""
        if not self.enabled:
            return False

        payload = self._build_event(ioc)
        ip      = payload["host"]

        for attempt in range(1, self.max_retries + 1):
            try:
                resp = requests.post(
                    self.endpoint,
                    headers=self.headers,
                    data=json.dumps(payload),
                    timeout=self.timeout,
                    verify=False,       # allow self-signed Splunk certs in lab setups
                )
                if resp.status_code == 200:
                    log.info(f"[Splunk] ✓ Sent IOC {ip} (score={payload['event']['threat_score']})")
                    return True
                else:
                    log.warning(f"[Splunk] Attempt {attempt}/{self.max_retries} — HTTP {resp.status_code}: {resp.text}")
            except requests.exceptions.ConnectionError:
                log.warning(f"[Splunk] Attempt {attempt}/{self.max_retries} — connection refused ({self.endpoint})")
            except requests.exceptions.Timeout:
                log.warning(f"[Splunk] Attempt {attempt}/{self.max_retries} — timeout after {self.timeout}s")
            except Exception as exc:
                log.error(f"[Splunk] Unexpected error: {exc}")
                break

            if attempt < self.max_retries:
                backoff = 2 ** attempt
                log.debug(f"[Splunk] Retrying in {backoff}s…")
                time.sleep(backoff)

        log.error(f"[Splunk] Failed to send IOC {ip} after {self.max_retries} attempts.")
        return False

    def send_batch(self, iocs: list) -> dict:
        """
        Send multiple IOCs as a single batched HEC request (newline-delimited JSON).
        Returns {"sent": int, "failed": int}.
        """
        if not self.enabled or not iocs:
            return {"sent": 0, "failed": len(iocs)}

        batch_payload = "\n".join(json.dumps(self._build_event(ioc)) for ioc in iocs)
        sent, failed  = 0, 0

        for attempt in range(1, self.max_retries + 1):
            try:
                resp = requests.post(
                    self.endpoint,
                    headers=self.headers,
                    data=batch_payload,
                    timeout=self.timeout * 3,
                    verify=False,
                )
                if resp.status_code == 200:
                    sent   = len(iocs)
                    failed = 0
                    log.info(f"[Splunk] ✓ Batch sent {sent} IOCs")
                    break
                else:
                    log.warning(f"[Splunk] Batch attempt {attempt} — HTTP {resp.status_code}")
            except Exception as exc:
                log.warning(f"[Splunk] Batch attempt {attempt} error: {exc}")

            if attempt < self.max_retries:
                time.sleep(2 ** attempt)
        else:
            failed = len(iocs)
            log.error(f"[Splunk] Batch failed after {self.max_retries} attempts.")

        return {"sent": sent, "failed": failed}


# ── CEF Syslog Exporter ───────────────────────────────────────────────────────

class CEFSyslogExporter:
    """
    Sends IOC events as CEF (Common Event Format) syslog messages.
    Supports UDP (fire-and-forget) and TCP (persistent connection).

    CEF format:
      CEF:Version|Device Vendor|Device Product|Device Version|
          SignatureID|Name|Severity|[Extension]
    """

    # CEF extension field mapping
    _CEF_FIELDS = {
        "src":           "src",           # source IP
        "cs1":           "cs1",           # labels (custom string 1)
        "cs1Label":      "cs1Label",
        "cs2":           "cs2",           # MITRE techniques (custom string 2)
        "cs2Label":      "cs2Label",
        "cs3":           "cs3",           # primary tactic
        "cs3Label":      "cs3Label",
        "cn1":           "cn1",           # threat score (custom number 1)
        "cn1Label":      "cn1Label",
        "cn2":           "cn2",           # confidence
        "cn2Label":      "cn2Label",
        "dvchost":       "dvchost",       # org / hosting provider
        "destinationDnsDomain": "destinationDnsDomain",
        "flexString1":   "flexString1",   # country
        "flexString1Label": "flexString1Label",
    }

    def __init__(
        self,
        host:  str = SIEM_SYSLOG_HOST,
        port:  int = SIEM_SYSLOG_PORT,
        proto: str = SIEM_SYSLOG_PROTO,
    ):
        self.host  = host
        self.port  = port
        self.proto = proto.lower()
        self._tcp_sock: Optional[socket.socket] = None

        log.info(f"[CEF] Syslog exporter initialised → {self.proto.upper()} {self.host}:{self.port}")

    # ── CEF construction ──────────────────────────────────────────────────────

    @staticmethod
    def _escape(value: str) -> str:
        """CEF extension values must escape \\ | = and newlines."""
        return (
            str(value)
            .replace("\\", "\\\\")
            .replace("|",  "\\|")
            .replace("=",  "\\=")
            .replace("\n", " ")
            .replace("\r", " ")
        )

    def _build_cef(self, ioc: dict) -> str:
        score      = ioc.get("threat_score", 0)
        ip         = ioc.get("ip") or ioc.get("value", "0.0.0.0")
        labels     = ioc.get("labels", [])
        techniques = ioc.get("mitre_techniques", [])
        tactic     = ioc.get("primary_tactic", "unknown")
        confidence = ioc.get("confidence", 0)
        country    = ioc.get("country", "")
        org        = ioc.get("org", "")
        severity   = score_to_cef_severity(score)

        # Signature ID encodes the primary tactic for easy SIEM correlation
        sig_id = f"TIP-{tactic.upper().replace(' ', '_')}"

        # Human-readable event name
        name = f"ThreatIntel: {ip} scored {score}/100 [{tactic}]"

        # Build extension key=value pairs
        ext_parts = [
            f"src={self._escape(ip)}",
            f"cn1={score}",
            f"cn1Label=ThreatScore",
            f"cn2={confidence}",
            f"cn2Label=Confidence",
            f"cs1={self._escape(','.join(labels))}",
            f"cs1Label=Labels",
            f"cs2={self._escape(','.join(techniques))}",
            f"cs2Label=MITRETechniques",
            f"cs3={self._escape(tactic)}",
            f"cs3Label=PrimaryTactic",
        ]
        if country:
            ext_parts.append(f"flexString1={self._escape(country)}")
            ext_parts.append("flexString1Label=Country")
        if org:
            ext_parts.append(f"dvchost={self._escape(org)}")

        extension = " ".join(ext_parts)

        # Syslog priority: facility 1 (user), severity mapped from CEF
        # RFC 5424 PRI = (facility * 8) + severity_level
        syslog_sev = max(0, min(7, 10 - severity))   # invert: CEF 10→syslog 0
        pri        = (1 * 8) + syslog_sev
        timestamp  = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")
        hostname   = socket.gethostname()

        cef_body = (
            f"CEF:0|{CEF_VENDOR}|{CEF_PRODUCT}|{CEF_VERSION}"
            f"|{sig_id}|{name}|{severity}|{extension}"
        )

        return f"<{pri}>{timestamp} {hostname} osint-tip: {cef_body}"

    # ── Transport ─────────────────────────────────────────────────────────────

    def _send_udp(self, message: str) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(message.encode("utf-8"), (self.host, self.port))
            return True
        except Exception as exc:
            log.error(f"[CEF] UDP send error: {exc}")
            return False

    def _ensure_tcp(self) -> bool:
        """Open or re-open a TCP socket if needed."""
        if self._tcp_sock:
            return True
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((self.host, self.port))
            self._tcp_sock = sock
            log.info(f"[CEF] TCP connected to {self.host}:{self.port}")
            return True
        except Exception as exc:
            log.error(f"[CEF] TCP connect error: {exc}")
            self._tcp_sock = None
            return False

    def _send_tcp(self, message: str) -> bool:
        for attempt in range(1, 3):
            if not self._ensure_tcp():
                return False
            try:
                self._tcp_sock.sendall((message + "\n").encode("utf-8"))
                return True
            except Exception as exc:
                log.warning(f"[CEF] TCP send attempt {attempt} error: {exc}")
                self._tcp_sock = None   # force reconnect
        return False

    def send(self, ioc: dict) -> bool:
        """Format and send a single IOC as a CEF syslog message."""
        message = self._build_cef(ioc)
        ip      = ioc.get("ip") or ioc.get("value", "?")

        if self.proto == "tcp":
            ok = self._send_tcp(message)
        else:
            ok = self._send_udp(message)

        if ok:
            log.info(f"[CEF] ✓ Sent IOC {ip} via {self.proto.upper()}")
        else:
            log.error(f"[CEF] ✗ Failed to send IOC {ip}")
        return ok

    def close(self):
        if self._tcp_sock:
            try:
                self._tcp_sock.close()
            except Exception:
                pass
            self._tcp_sock = None


# ── SIEM Router ───────────────────────────────────────────────────────────────

class SIEMRouter:
    """
    Single entry point called after every IOC upsert.
    Filters by score >= SIEM_MIN_SCORE, then dispatches to all enabled exporters.

    Usage:
        router = SIEMRouter()
        router.route(ioc_dict)          # call after MongoDB upsert
        router.route_batch(ioc_list)    # after bulk scan
    """

    def __init__(self, min_score: int = SIEM_MIN_SCORE):
        self.min_score = min_score
        self.splunk    = SplunkHECExporter()
        self.cef       = CEFSyslogExporter()
        log.info(f"[SIEMRouter] Initialised — forwarding IOCs with score >= {self.min_score}")

    def _should_forward(self, ioc: dict) -> bool:
        score = ioc.get("threat_score", 0)
        if score < self.min_score:
            log.debug(f"[SIEMRouter] Skipping {ioc.get('ip','?')} — score {score} < {self.min_score}")
            return False
        return True

    def route(self, ioc: dict) -> dict:
        """
        Route a single IOC to all SIEM exporters.
        Returns {"splunk": bool, "cef": bool, "forwarded": bool}.
        """
        if not self._should_forward(ioc):
            return {"splunk": False, "cef": False, "forwarded": False}

        ip    = ioc.get("ip") or ioc.get("value", "?")
        score = ioc.get("threat_score", 0)
        log.info(f"[SIEMRouter] Forwarding {ip} (score={score}) to SIEM exporters")

        splunk_ok = self.splunk.send(ioc)
        cef_ok    = self.cef.send(ioc)

        return {
            "splunk":    splunk_ok,
            "cef":       cef_ok,
            "forwarded": splunk_ok or cef_ok,
        }

    def route_batch(self, iocs: list) -> dict:
        """
        Route a list of IOCs.  Uses Splunk batch endpoint for efficiency.
        Returns {"total": int, "forwarded": int, "splunk": dict, "cef_sent": int}.
        """
        eligible = [ioc for ioc in iocs if self._should_forward(ioc)]

        if not eligible:
            log.info(f"[SIEMRouter] Batch: 0/{len(iocs)} IOCs met score threshold {self.min_score}")
            return {"total": len(iocs), "forwarded": 0, "splunk": {}, "cef_sent": 0}

        log.info(f"[SIEMRouter] Batch: forwarding {len(eligible)}/{len(iocs)} IOCs")

        splunk_result = self.splunk.send_batch(eligible)

        cef_sent = 0
        for ioc in eligible:
            if self.cef.send(ioc):
                cef_sent += 1

        return {
            "total":     len(iocs),
            "forwarded": len(eligible),
            "splunk":    splunk_result,
            "cef_sent":  cef_sent,
        }

    def close(self):
        self.cef.close()