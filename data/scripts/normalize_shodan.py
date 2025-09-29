# scripts/normalize_shodan.py
import datetime
import os
import sys
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def normalize_shodan():
    DATE = datetime.date.today().isoformat()
    
    # Input file
    raw_file = f"data/raw/shodan/{DATE}.jsonl"
    
    # Output file
    out_dir = f"data/processed/shodan"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    # Read raw data
    raw_data = read_jsonl(raw_file)
    if not raw_data:
        print("❌ No raw data found to normalize")
        return
    
    normalized_data = []
    
    for item in raw_data:
        # Extract basic information
        ip = item.get('ip_str', '')
        port = item.get('port', '')
        org = item.get('org', '')
        isp = item.get('isp', '')
        country = item.get('country_name', '')
        
        # Create normalized object
        normalized = {
            "indicator": ip,
            "type": "ipv4",
            "timestamp": item.get('timestamp', datetime.datetime.now().isoformat()),
            "source": "shodan",
            "raw_data": {
                "port": port,
                "organization": org,
                "isp": isp,
                "country": country,
                "query": item.get('_query', ''),
                "collected_at": item.get('_collected_at', '')
            },
            "provenance": {
                "source": "shodan",
                "original_data": {
                    "ip": ip,
                    "port": port,
                    "org": org
                }
            }
        }
        
        # Add location if available
        location = item.get('location', {})
        if location:
            normalized["raw_data"]["location"] = {
                "city": location.get('city', ''),
                "country": location.get('country_name', ''),
                "latitude": location.get('latitude', ''),
                "longitude": location.get('longitude', '')
            }
        
        normalized_data.append(normalized)
    
    # Save normalized data
    write_jsonl(out_file, normalized_data)
    print(f"✅ Normalized {len(normalized_data)} Shodan records to: {out_file}")

if __name__ == "__main__":
    normalize_shodan()