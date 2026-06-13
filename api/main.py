from fastapi import FastAPI, Query, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional, List
from database.mongo import collection, upsert_indicator
from bson import ObjectId
import json
import ipaddress
import sys
import os
import BaseModel

# Allow importing from project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors.virustotal import get_ip_report as vt_report
from collectors.abuseipdb  import get_ip_report as abuse_report
from collectors.shodan     import get_ip_report as shodan_report
from collectors.otx        import get_ip_report as otx_report
from collectors.abusech    import get_ip_report as ipsum_report
from utils.parser          import calculate_threat_score, sanitize_data
from utils.normalizer      import normalize_to_stix
from integrations.siem     import SIEMRouter

app = FastAPI(
    title="OSINT Threat Intelligence Platform",
    description="Query stored threat indicators enriched with STIX 2.1, MITRE ATT&CK mapping, and multi-source scoring.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5000",
        "http://127.0.0.1:5000",
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─── Helpers ───────────────────────────────────────────

def serialize(doc):
    """Convert MongoDB document to JSON-serializable dict."""
    if doc is None:
        return None
    if "_id" in doc:
        doc["_id"] = str(doc["_id"])
    return doc


def collect_safe(fn, source_name: str) -> dict:
    """Run a collector and return empty dict on failure."""
    try:
        return fn()
    except Exception as e:
        print(f"[WARN] {source_name} collector failed: {e}")
        return {}


def build_query(
    min_score, max_score, tactic,
    label, technique_id, is_expired, country
):
    query = {}
    if min_score is not None:
        query.setdefault("threat_score", {})["$gte"] = min_score
    if max_score is not None:
        query.setdefault("threat_score", {})["$lte"] = max_score
    if tactic:
        query["primary_tactic"] = {"$regex": tactic, "$options": "i"}
    if label:
        query["labels"] = {"$in": [label.lower()]}
    if technique_id:
        query["mitre_techniques.id"] = technique_id.upper()
    if is_expired is not None:
        query["is_expired"] = is_expired
    if country:
        query["infrastructure.country"] = {"$regex": country, "$options": "i"}
    return query


# ─── Routes ────────────────────────────────────────────

@app.get("/")
def root():
    return {
        "name":    "OSINT-TIP API",
        "version": "1.0.0",
        "endpoints": [
            "POST /scan/{ip}",
            "GET  /iocs",
            "GET  /iocs/{ip}",
            "GET  /iocs/search",
            "GET  /iocs/stats",
            "GET  /iocs/critical",
            "GET  /iocs/tactic/{tactic}",
            "GET  /iocs/technique/{technique_id}",
        ]
    }


@app.post("/scan/{ip}")
def scan_ip(ip: str):
    """
    Trigger a live OSINT scan for a given IP address.
    Runs all 5 collectors, scores, normalises to STIX 2.1,
    stores in MongoDB, and returns the full indicator document.
    """
    # Validate IP
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {ip!r}")

    # Run all collectors (failures are non-fatal)
    vt_data     = collect_safe(lambda: vt_report(ip),     "VirusTotal")
    abuse_data  = collect_safe(lambda: abuse_report(ip),  "AbuseIPDB")
    shodan_data = collect_safe(lambda: shodan_report(ip), "Shodan")
    otx_data    = collect_safe(lambda: otx_report(ip),    "OTX")
    ipsum_data  = collect_safe(lambda: ipsum_report(ip),  "abuse.ch")

    # Score + sanitize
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
        threat_score
    )

    # Store
    upsert_indicator(document)

    # ── If dedup skipped insert, fetch the existing document from MongoDB ──
    # upsert_indicator returns None when no changes detected (same hash).
    # In that case our local `document` dict has no "_id" key yet, so we
    # pull the stored version back from MongoDB to get the full document.
    if "_id" not in document:
        document = collection.find_one({"ip": ip})
        if not document:
            raise HTTPException(status_code=500, detail="Failed to retrieve indicator after upsert.")

    # SIEM forward
    router = SIEMRouter()
    try:
        siem_result = router.route(document)
        document["siem_forwarded"] = siem_result.get("forwarded", False)
    finally:
        router.close()

    return serialize(document)


@app.get("/iocs")
def list_iocs(
    limit:   int = Query(default=20, ge=1, le=100),
    skip:    int = Query(default=0,  ge=0),
    sort_by: str = Query(default="threat_score"),
):
    docs  = list(collection.find({}).sort(sort_by, -1).skip(skip).limit(limit))
    total = collection.count_documents({})
    return {"total": total, "limit": limit, "skip": skip, "results": [serialize(d) for d in docs]}


@app.get("/iocs/stats")
def get_stats():
    total    = collection.count_documents({})
    critical = collection.count_documents({"threat_score": {"$gte": 75}})
    high     = collection.count_documents({"threat_score": {"$gte": 50, "$lt": 75}})
    medium   = collection.count_documents({"threat_score": {"$gte": 25, "$lt": 50}})
    low      = collection.count_documents({"threat_score": {"$lt": 25}})
    expired  = collection.count_documents({"is_expired": True})

    tactic_pipeline = [
        {"$group": {"_id": "$primary_tactic", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}, {"$limit": 5}
    ]
    top_tactics = [{"tactic": t["_id"], "count": t["count"]} for t in collection.aggregate(tactic_pipeline)]

    technique_pipeline = [
        {"$unwind": "$mitre_techniques"},
        {"$group": {"_id": "$mitre_techniques.id", "name": {"$first": "$mitre_techniques.name"}, "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}, {"$limit": 5}
    ]
    top_techniques = [{"id": t["_id"], "name": t["name"], "count": t["count"]} for t in collection.aggregate(technique_pipeline)]

    return {
        "total_indicators": total,
        "threat_levels": {"critical": critical, "high": high, "medium": medium, "low": low, "expired": expired},
        "top_tactics":    top_tactics,
        "top_techniques": top_techniques
    }


@app.get("/iocs/critical")
def get_critical(limit: int = Query(default=10, ge=1, le=50)):
    docs = list(collection.find({"threat_score": {"$gte": 75}}).sort("threat_score", -1).limit(limit))
    return {"count": len(docs), "results": [serialize(d) for d in docs]}


@app.get("/iocs/search")
def search_iocs(
    min_score:    Optional[int]  = Query(default=None),
    max_score:    Optional[int]  = Query(default=None),
    tactic:       Optional[str]  = Query(default=None),
    label:        Optional[str]  = Query(default=None),
    technique_id: Optional[str]  = Query(default=None),
    is_expired:   Optional[bool] = Query(default=None),
    country:      Optional[str]  = Query(default=None),
    limit:        int            = Query(default=20, ge=1, le=100),
):
    query = build_query(min_score, max_score, tactic, label, technique_id, is_expired, country)
    docs  = list(collection.find(query).sort("threat_score", -1).limit(limit))
    total = collection.count_documents(query)
    return {"query": query, "total": total, "results": [serialize(d) for d in docs]}


@app.get("/iocs/tactic/{tactic}")
def get_by_tactic(tactic: str, limit: int = Query(default=20, ge=1, le=100)):
    query = {"primary_tactic": {"$regex": tactic, "$options": "i"}}
    docs  = list(collection.find(query).sort("threat_score", -1).limit(limit))
    total = collection.count_documents(query)
    if total == 0:
        raise HTTPException(status_code=404, detail=f"No indicators found for tactic: {tactic}")
    return {"tactic": tactic, "total": total, "results": [serialize(d) for d in docs]}


@app.get("/iocs/technique/{technique_id}")
def get_by_technique(technique_id: str, limit: int = Query(default=20, ge=1, le=100)):
    query = {"mitre_techniques.id": technique_id.upper()}
    docs  = list(collection.find(query).sort("threat_score", -1).limit(limit))
    total = collection.count_documents(query)
    if total == 0:
        raise HTTPException(status_code=404, detail=f"No indicators found for technique: {technique_id}")
    return {"technique_id": technique_id.upper(), "total": total, "results": [serialize(d) for d in docs]}


@app.get("/iocs/{ip}")
def get_by_ip(ip: str):
    doc = collection.find_one({"ip": ip})
    if not doc:
        raise HTTPException(status_code=404, detail=f"No indicator found for IP: {ip}")
    return serialize(doc)