import os
from pymongo import MongoClient
from datetime import datetime, timezone
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
client = MongoClient(MONGO_URI)
db = client["threat_intel"]
collection = db["indicators"]


def create_indexes():
    """Remove duplicate IPs first, then create all required indexes."""
    pipeline = [
        {"$group": {"_id": "$ip", "count": {"$sum": 1}, "ids": {"$push": "$_id"}}},
        {"$match": {"count": {"$gt": 1}}}
    ]
    duplicates = collection.aggregate(pipeline)
    for dup in duplicates:
        ids_to_delete = dup["ids"][1:]
        collection.delete_many({"_id": {"$in": ids_to_delete}})
        print(f"Removed {len(ids_to_delete)} duplicate(s) for IP: {dup['_id']}")

    collection.create_index("ip", unique=True)
    collection.create_index("threat_score")
    collection.create_index("labels")
    collection.create_index("expires_at")
    collection.create_index("indicator_hash")
    print("Unique index created on 'ip'")


def upsert_indicator(document):
    """
    Smart upsert:
    - Same hash → skip, no update needed
    - Hash changed → update with new intel
    - New IP → insert fresh document
    """
    ip       = document["ip"]
    new_hash = document.get("indicator_hash")

    existing = collection.find_one({"ip": ip}, {"indicator_hash": 1})

    if existing and existing.get("indicator_hash") == new_hash:
        print(f"[Dedup] No changes detected for {ip} — skipping update")
        return None

    document["last_updated"] = datetime.now(timezone.utc).isoformat()

    result = collection.update_one(
        {"ip": ip},
        {"$set": document},
        upsert=True
    )

    if result.upserted_id:
        print(f"[MongoDB] New indicator inserted for {ip}")
    else:
        print(f"[MongoDB] Indicator updated for {ip}")

    return result


def mark_expired_indicators():
    """Mark all documents past their TTL as expired."""
    now = datetime.now(timezone.utc).isoformat()
    result = collection.update_many(
        {"expires_at": {"$lt": now}, "is_expired": False},
        {"$set": {"is_expired": True}}
    )
    if result.modified_count:
        print(f"[TTL] Marked {result.modified_count} indicator(s) as expired")


# Run once at startup
create_indexes()
mark_expired_indicators()