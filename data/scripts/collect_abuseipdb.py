# scripts/collect_abuseipdb.py
import datetime
import requests
import os
import json
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import env, ensure_dir

def fetch_abuseipdb_blacklist():
    """Fetch AbuseIPDB blacklist - completely free"""
    API_KEY = env("ABUSEIPDB_API_KEY")
    
    if not API_KEY:
        print("❌ ABUSEIPDB_API_KEY not found in .env file")
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/abuseipdb"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}.jsonl")
    
    print("🔍 Fetching AbuseIPDB blacklist...")
    
    url = "https://api.abuseipdb.com/api/v2/blacklist"
    
    headers = {
        'Key': API_KEY,
        'Accept': 'application/json'
    }
    
    # Parameters for blacklist
    params = {
        'confidenceMinimum': 90,  # Highly malicious IPs
        'limit': 50,              # Free tier allows up to 100
        'onlyCountries': 'US,CN,IN,RU'  # Focus on major countries
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            blacklist = data.get("data", [])
            
            all_results = []
            for entry in blacklist:
                result = {
                    "ipAddress": entry.get("ipAddress", ""),
                    "abuseConfidenceScore": entry.get("abuseConfidenceScore", 0),
                    "countryCode": entry.get("countryCode", ""),
                    "isp": entry.get("isp", ""),
                    "domain": entry.get("domain", ""),
                    "totalReports": entry.get("totalReports", 0),
                    "numDistinctUsers": entry.get("numDistinctUsers", 0),
                    "lastReportedAt": entry.get("lastReportedAt", ""),
                    "isWhitelisted": entry.get("isWhitelisted", False),
                    "isPublic": entry.get("isPublic", True),
                    "ipVersion": entry.get("ipVersion", 4),
                    "source": "abuseipdb_blacklist",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                all_results.append(result)
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} AbuseIPDB blacklist entries to: {OUT_FILE}")
            
            # Show sample
            if all_results:
                print("📋 Sample blacklist entry:")
                sample = all_results[0]
                print(f"   IP: {sample['ipAddress']}")
                print(f"   Abuse Score: {sample['abuseConfidenceScore']}%")
                print(f"   Country: {sample['countryCode']}")
                print(f"   Reports: {sample['totalReports']}")
            
            return True
            
        elif response.status_code == 429:
            print("❌ Rate limited - try again later")
            return False
        else:
            print(f"❌ AbuseIPDB API error: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching AbuseIPDB blacklist: {e}")
        return False

def fetch_abuseipdb_reports():
    """Fetch recent AbuseIPDB reports - free tier"""
    API_KEY = env("ABUSEIPDB_API_KEY")
    
    if not API_KEY:
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/abuseipdb"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_reports.jsonl")
    
    print("🔍 Fetching recent AbuseIPDB reports...")
    
    url = "https://api.abuseipdb.com/api/v2/reports"
    
    headers = {
        'Key': API_KEY,
        'Accept': 'application/json'
    }
    
    # Get reports from last 24 hours
    params = {
        'maxAgeInDays': 1,
        'limit': 30,  # Free tier limit
        'page': 1
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            reports = data.get("data", [])
            
            all_results = []
            for entry in reports:
                result = {
                    "reportedAt": entry.get("reportedAt", ""),
                    "ipAddress": entry.get("ipAddress", ""),
                    "categories": entry.get("categories", []),
                    "comment": entry.get("comment", ""),
                    "reporterId": entry.get("reporterId", ""),
                    "reporterCountryCode": entry.get("reporterCountryCode", ""),
                    "source": "abuseipdb_reports",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                all_results.append(result)
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} AbuseIPDB reports to: {OUT_FILE}")
            return True
            
        else:
            print(f"❌ AbuseIPDB reports API error: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching AbuseIPDB reports: {e}")
        return False

if __name__ == "__main__":
    fetch_abuseipdb_blacklist()
    fetch_abuseipdb_reports()