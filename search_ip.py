import sys
from database.mongo import collection

if len(sys.argv) < 2:
    print("Usage: python search_ip.py <IP>")
    exit()

ip = sys.argv[1]

result = collection.find_one({"ip": ip})

if result:
    print("Threat Intelligence Found:\n")
    print("IP:", result["ip"])
    print("Threat Score:", result.get("threat_score", "N/A"))
else:
    print("No record found for this IP")