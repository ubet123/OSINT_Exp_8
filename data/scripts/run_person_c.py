# scripts/run_person_c.py
import sys
import os
import datetime
import json

# Add scripts directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from utils import env

def main():
    print("🚀 Starting Person C's Pipeline...")
    
    # Check if we have AbuseIPDB API key
    abuseipdb_key = env("ABUSEIPDB_API_KEY")
    abuseipdb_working = abuseipdb_key and abuseipdb_key != "YOUR_ACTUAL_ABUSEIPDB_API_KEY_HERE"
    
    if abuseipdb_working:
        print("🔑 AbuseIPDB API key found - using REAL API")
    else:
        print("🔧 AbuseIPDB API key not found - using mock data")
    
    # Step 1: Collect AbuseIPDB data (if API key available)
    if abuseipdb_working:
        print("\n📥 Step 1: Collecting AbuseIPDB blacklist...")
        from collect_abuseipdb import fetch_abuseipdb_blacklist, fetch_abuseipdb_reports
        fetch_abuseipdb_blacklist()
        fetch_abuseipdb_reports()
        
        print("\n🔄 Step 2: Normalizing AbuseIPDB data...")
        from normalize_abuseipdb import normalize_abuseipdb
        normalize_abuseipdb()
    else:
        print("\n📥 Step 1: Skipping AbuseIPDB collection (no API key)")
    
    # Step 3: Collect Shodan data
    print("\n📥 Step 3: Collecting Shodan data...")
    from collect_shodan import fetch_shodan_free_tier
    shodan_success = fetch_shodan_free_tier()
    
    # Step 4: Normalize Shodan
    print("\n🔄 Step 4: Normalizing Shodan data...")
    from normalize_shodan import normalize_shodan
    normalize_shodan()
    
    # Step 5: Enrich Shodan with AbuseIPDB
    print("\n🎯 Step 5: Enriching Shodan data with AbuseIPDB...")
    from enrich_shodan_with_abuseipdb import enrich_with_abuseipdb
    enrich_with_abuseipdb()
    
    print(f"\n✅ Person C's pipeline completed!")
    
    # Show summary
    DATE = datetime.date.today().isoformat()
    print(f"\n📊 Summary for {DATE}:")
    
    # Count files created
    file_counts = {}
    data_folders = ["raw", "processed", "processed_enriched"]
    
    for folder in data_folders:
        folder_path = f"data/{folder}"
        if os.path.exists(folder_path):
            for source in os.listdir(folder_path):
                source_path = os.path.join(folder_path, source)
                if os.path.isdir(source_path):
                    data_file = os.path.join(source_path, f"{DATE}.jsonl")
                    if os.path.exists(data_file):
                        with open(data_file, 'r', encoding='utf-8') as f:
                            lines = f.readlines()
                        file_counts[f"{folder}/{source}"] = len(lines)
    
    for file_path, count in file_counts.items():
        print(f"  {file_path}: {count} records")
    
    print(f"\n🎯 Next: Share your processed_enriched/shodan data with your group for merging!")

if __name__ == "__main__":
    main()