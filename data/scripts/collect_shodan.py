# scripts/collect_shodan.py
import datetime
import time
import requests
import os
import json
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import env, ensure_dir

def fetch_shodan_free_tier():
    """Use Shodan endpoints that work with free tier"""
    API_KEY = env("SHODAN_API_KEY")
    
    if not API_KEY:
        print("❌ SHODAN_API_KEY not found in .env file")
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/shodan"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}.jsonl")

    print("🔍 Using Shodan free tier endpoints...")
    
    all_results = []
    
    # Endpoints that work with free tier
    endpoints = [
        {
            "name": "scanning_targets",
            "url": "https://api.shodan.io/shodan/ports",
            "params": {"key": API_KEY}
        },
        {
            "name": "protocols", 
            "url": "https://api.shodan.io/shodan/protocols",
            "params": {"key": API_KEY}
        },
        {
            "name": "services",
            "url": "https://api.shodan.io/shodan/services",
            "params": {"key": API_KEY}
        }
    ]
    
    for endpoint in endpoints:
        print(f"📡 Fetching {endpoint['name']}...")
        
        try:
            response = requests.get(
                endpoint["url"], 
                params=endpoint["params"], 
                timeout=30
            )
            
            if response.status_code == 200:
                data = response.json()
                
                # Convert to our format
                if endpoint["name"] == "scanning_targets":
                    # This returns ports that Shodan scans
                    for port in data.get("ports", [])[:10]:  # Take first 10 ports
                        result = {
                            "port": port,
                            "type": "scanning_target",
                            "source": "shodan_ports",
                            "_collected_at": datetime.datetime.now().isoformat(),
                            "_endpoint": endpoint["name"]
                        }
                        all_results.append(result)
                        
                elif endpoint["name"] == "protocols":
                    # This returns protocols Shodan understands
                    for protocol, info in list(data.items())[:10]:  # First 10 protocols
                        result = {
                            "protocol": protocol,
                            "description": info.get("description", ""),
                            "source": "shodan_protocols", 
                            "_collected_at": datetime.datetime.now().isoformat(),
                            "_endpoint": endpoint["name"]
                        }
                        all_results.append(result)
                        
                elif endpoint["name"] == "services":
                    # This returns services Shodan recognizes
                    for port, service in list(data.items())[:10]:  # First 10 services
                        result = {
                            "port": port,
                            "service": service,
                            "source": "shodan_services",
                            "_collected_at": datetime.datetime.now().isoformat(),
                            "_endpoint": endpoint["name"]
                        }
                        all_results.append(result)
                
                print(f"   ✅ Got {len([r for r in all_results if r['_endpoint'] == endpoint['name']])} items")
                
            else:
                print(f"   ❌ HTTP {response.status_code}: {response.text}")
                
        except Exception as e:
            print(f"   ❌ Error: {e}")
        
        time.sleep(1)  # Be polite
    
    # Also try the community API which is free
    print("📡 Trying Shodan community queries...")
    try:
        # These are limited but free queries
        community_url = "https://api.shodan.io/shodan/host/search"
        params = {
            "key": API_KEY,
            "query": "country:US product:Apache",  # Simple query that might work
            "page": 1
        }
        
        response = requests.get(community_url, params=params, timeout=30)
        if response.status_code == 200:
            data = response.json()
            matches = data.get("matches", [])
            
            for match in matches:
                match["_source"] = "shodan_community"
                match["_collected_at"] = datetime.datetime.now().isoformat()
                all_results.append(match)
            
            print(f"   ✅ Got {len(matches)} community results")
        else:
            print(f"   ℹ️ Community search not available: {response.status_code}")
            
    except Exception as e:
        print(f"   ❌ Community search error: {e}")
    
    # Save results
    if all_results:
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            for obj in all_results:
                f.write(json.dumps(obj, ensure_ascii=False) + "\n")
        print(f"\n✅ Saved {len(all_results)} Shodan results to: {OUT_FILE}")
        
        # Show sample
        print("📋 Sample data:")
        for i, sample in enumerate(all_results[:2]):
            print(f"   {i+1}. {json.dumps(sample, indent=2)}")
            
        return True
    else:
        print("\n❌ No data collected - using fallback")
        return False

def create_fallback_data():
    """Create realistic mock data"""
    from create_mock_data import create_mock_shodan_data
    print("🔄 Creating realistic mock data...")
    create_mock_shodan_data()
    return True

if __name__ == "__main__":
    print("🚀 Starting Shodan Data Collection (Free Tier)...")
    
    success = fetch_shodan_free_tier()
    if not success:
        print("\n💡 Using mock data for development...")
        create_fallback_data()