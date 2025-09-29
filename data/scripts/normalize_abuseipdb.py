# scripts/normalize_abuseipdb.py
import datetime
import os
import sys
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def normalize_abuseipdb():
    DATE = datetime.date.today().isoformat()
    
    # Input files
    blacklist_file = f"data/raw/abuseipdb/{DATE}.jsonl"
    reports_file = f"data/raw/abuseipdb/{DATE}_reports.jsonl"
    
    # Output file
    out_dir = f"data/processed/abuseipdb"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    normalized_data = []
    
    # Normalize blacklist data
    blacklist_data = read_jsonl(blacklist_file)
    for item in blacklist_data:
        normalized = {
            "indicator": item.get("ipAddress", ""),
            "type": "ipv4",
            "timestamp": item.get("lastReportedAt", datetime.datetime.now().isoformat()),
            "source": "abuseipdb",
            "raw_data": {
                "abuse_confidence_score": item.get("abuseConfidenceScore", 0),
                "country_code": item.get("countryCode", ""),
                "isp": item.get("isp", ""),
                "domain": item.get("domain", ""),
                "total_reports": item.get("totalReports", 0),
                "distinct_users": item.get("numDistinctUsers", 0),
                "is_whitelisted": item.get("isWhitelisted", False),
                "is_public": item.get("isPublic", True)
            },
            "provenance": {
                "source": "abuseipdb_blacklist",
                "confidence_score": item.get("abuseConfidenceScore", 0),
                "collection_time": item.get("_collected_at", "")
            }
        }
        normalized_data.append(normalized)
    
    # Normalize reports data
    reports_data = read_jsonl(reports_file)
    for item in reports_data:
        normalized = {
            "indicator": item.get("ipAddress", ""),
            "type": "ipv4", 
            "timestamp": item.get("reportedAt", datetime.datetime.now().isoformat()),
            "source": "abuseipdb",
            "raw_data": {
                "categories": item.get("categories", []),
                "comment": item.get("comment", ""),
                "reporter_country": item.get("reporterCountryCode", ""),
                "report_time": item.get("reportedAt", "")
            },
            "provenance": {
                "source": "abuseipdb_reports",
                "reporter_id": item.get("reporterId", ""),
                "collection_time": item.get("_collected_at", "")
            }
        }
        normalized_data.append(normalized)
    
    # Save normalized data
    if normalized_data:
        write_jsonl(out_file, normalized_data)
        print(f"✅ Normalized {len(normalized_data)} AbuseIPDB records to: {out_file}")
        
        # Print sample
        print("📋 Sample normalized AbuseIPDB record:")
        print(json.dumps(normalized_data[0], indent=2))
    else:
        print("❌ No AbuseIPDB data found to normalize")

if __name__ == "__main__":
    normalize_abuseipdb()