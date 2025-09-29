# scripts/enrich_shodan_with_abuseipdb.py
import datetime
import os
import sys
import json
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir, env

def enrich_with_abuseipdb():
    DATE = datetime.date.today().isoformat()
    
    # Input file (normalized data)
    input_file = f"data/processed/shodan/{DATE}.jsonl"
    
    # Output file
    out_dir = f"data/processed_enriched/shodan"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    # Cache file
    cache_dir = "data/cache"
    ensure_dir(cache_dir)
    cache_file = os.path.join(cache_dir, "abuseipdb_cache.json")
    
    # Load cache
    cache = {}
    if os.path.exists(cache_file):
        try:
            with open(cache_file, 'r', encoding='utf-8') as f:
                cache = json.load(f)
        except:
            cache = {}
    
    # Read normalized data
    normalized_data = read_jsonl(input_file)
    if not normalized_data:
        print("❌ No normalized data found to enrich")
        return
    
    API_KEY = env("ABUSEIPDB_API_KEY")
    use_real_api = API_KEY is not None
    
    if not use_real_api:
        print("🔧 Using mock AbuseIPDB data (no API key found)")
    else:
        print("🎯 Using REAL AbuseIPDB API for enrichment")
    
    enriched_data = []
    enriched_count = 0
    
    for item in normalized_data:
        ip = item.get('indicator', '')
        
        # Skip if not an IP
        if not ip or item.get('type') != 'ipv4':
            enriched_data.append(item)
            continue
        
        # Check cache first
        if ip in cache:
            print(f"📦 Using cached AbuseIPDB data for {ip}")
            abuse_data = cache[ip]
            enriched_count += 1
        else:
            if use_real_api:
                print(f"🔍 Checking REAL AbuseIPDB for {ip}")
                abuse_data = check_abuseipdb_real(ip, API_KEY)
                if abuse_data:
                    cache[ip] = abuse_data
                    enriched_count += 1
                # Be nice to the API - free tier has limits
                time.sleep(1.5)
            else:
                # Use mock data
                from create_mock_data import create_mock_abuseipdb_response
                abuse_data = create_mock_abuseipdb_response(ip)
                if abuse_data:
                    cache[ip] = abuse_data
                    enriched_count += 1
        
        # Add enrichment data
        enriched_item = item.copy()
        if abuse_data:
            enriched_item["enrichment"] = {
                "abuseipdb": abuse_data,
                "risk_score": abuse_data.get("abuseConfidenceScore", 0),
                "reputation": "malicious" if abuse_data.get("abuseConfidenceScore", 0) > 80 else 
                             "suspicious" if abuse_data.get("abuseConfidenceScore", 0) > 30 else "clean",
                "categories": list(set([cat for report in abuse_data.get("reports", []) for cat in report.get("categories", [])])),
                "country": abuse_data.get("countryCode", ""),
                "isp": abuse_data.get("isp", "")
            }
        
        enriched_data.append(enriched_item)
    
    # Save enriched data
    write_jsonl(out_file, enriched_data)
    print(f"✅ Enriched {enriched_count}/{len(normalized_data)} records to: {out_file}")
    
    # Save cache
    with open(cache_file, 'w', encoding='utf-8') as f:
        json.dump(cache, f, indent=2)
    
    # Print sample
    if enriched_data and any('enrichment' in item for item in enriched_data):
        print("📋 Sample enriched record:")
        sample = next(item for item in enriched_data if 'enrichment' in item)
        display_sample = sample.copy()
        # Truncate for display
        if 'enrichment' in display_sample and 'abuseipdb' in display_sample['enrichment']:
            display_sample['enrichment']['abuseipdb'] = {k: v for k, v in display_sample['enrichment']['abuseipdb'].items() 
                                                         if k in ['ipAddress', 'abuseConfidenceScore', 'countryCode', 'isp']}
        print(json.dumps(display_sample, indent=2))

def check_abuseipdb_real(ip, api_key):
    """Check IP reputation with real AbuseIPDB API"""
    import requests
    url = "https://api.abuseipdb.com/api/v2/check"
    
    headers = {
        'Key': api_key,
        'Accept': 'application/json'
    }
    
    params = {
        'ipAddress': ip,
        'maxAgeInDays': 90,
        'verbose': True
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            return data.get('data', {})
        elif response.status_code == 429:
            print(f"❌ Rate limited for {ip} - will use cached/mock data")
            return None
        else:
            print(f"❌ AbuseIPDB API error for {ip}: {response.status_code}")
            return None
            
    except Exception as e:
        print(f"❌ Error checking AbuseIPDB for {ip}: {e}")
        return None

if __name__ == "__main__":
    enrich_with_abuseipdb()