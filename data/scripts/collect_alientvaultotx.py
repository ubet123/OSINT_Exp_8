# scripts/collect_alienvault_otx.py
import datetime
import requests
import os
import json
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import env, ensure_dir

def fetch_otx_pulses():
    """Fetch AlienVault OTX pulses - free tier"""
    API_KEY = env("ALIENVAULT_OTX_KEY")
    
    if not API_KEY:
        print("❌ ALIENVAULT_OTX_KEY not found in .env file")
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/alienvault_otx"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_pulses.jsonl")
    
    print("🔍 Fetching AlienVault OTX pulses...")
    
    # Get subscribed pulses (free tier)
    url = "https://otx.alienvault.com/api/v1/pulses/subscribed"
    
    headers = {
        'X-OTX-API-KEY': API_KEY,
        'Accept': 'application/json'
    }
    
    params = {
        'limit': 50,  # Free tier limit
        'page': 1
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            pulses = data.get("results", [])
            
            all_results = []
            for pulse in pulses:
                result = {
                    "id": pulse.get("id", ""),
                    "name": pulse.get("name", ""),
                    "description": pulse.get("description", ""),
                    "author": pulse.get("author", {}).get("username", ""),
                    "created": pulse.get("created", ""),
                    "modified": pulse.get("modified", ""),
                    "tlp": pulse.get("tlp", ""),
                    "public": pulse.get("public", False),
                    "indicator_count": pulse.get("indicator_count", 0),
                    "indicators": [],
                    "tags": pulse.get("tags", []),
                    "targeted_countries": pulse.get("targeted_countries", []),
                    "adversary": pulse.get("adversary", ""),
                    "attack_ids": pulse.get("attack_ids", []),
                    "source": "alienvault_otx_pulses",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                
                # Get indicators for this pulse
                indicators = get_pulse_indicators(pulse.get("id", ""), API_KEY)
                if indicators:
                    result["indicators"] = indicators
                
                all_results.append(result)
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} AlienVault OTX pulses to: {OUT_FILE}")
            
            # Show sample
            if all_results:
                print("📋 Sample OTX pulse:")
                sample = all_results[0]
                print(f"   Name: {sample['name']}")
                print(f"   Author: {sample['author']}")
                print(f"   Indicators: {sample['indicator_count']}")
                print(f"   Tags: {', '.join(sample['tags'][:3])}")
            
            return True
            
        elif response.status_code == 401:
            print("❌ Invalid AlienVault OTX API key")
            return False
        elif response.status_code == 429:
            print("❌ Rate limited - try again later")
            return False
        else:
            print(f"❌ AlienVault OTX API error: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching AlienVault OTX pulses: {e}")
        return False

def get_pulse_indicators(pulse_id, api_key):
    """Get indicators for a specific pulse"""
    if not pulse_id:
        return []
    
    url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators"
    
    headers = {
        'X-OTX-API-KEY': api_key,
        'Accept': 'application/json'
    }
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            indicators = []
            
            for indicator in data.get("results", []):
                indicator_data = {
                    "type": indicator.get("type", ""),
                    "indicator": indicator.get("indicator", ""),
                    "title": indicator.get("title", ""),
                    "description": indicator.get("description", ""),
                    "created": indicator.get("created", ""),
                    "is_active": indicator.get("is_active", True),
                    "content": indicator.get("content", "")
                }
                indicators.append(indicator_data)
            
            return indicators
        else:
            return []
            
    except Exception:
        return []

def fetch_otx_indicators():
    """Fetch AlienVault OTX indicators for specific IPs/Domains"""
    API_KEY = env("ALIENVAULT_OTX_KEY")
    
    if not API_KEY:
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/alienvault_otx"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_indicators.jsonl")
    
    print("🔍 Fetching AlienVault OTX indicators...")
    
    # Example indicators to check (you can modify this list)
    indicators_to_check = [
        {"type": "IPv4", "value": "8.8.8.8"},
        {"type": "IPv4", "value": "1.1.1.1"},
        {"type": "domain", "value": "google.com"},
        {"type": "domain", "value": "example.com"},
        {"type": "hostname", "value": "malicious-domain.com"}
    ]
    
    all_results = []
    
    for indicator in indicators_to_check:
        indicator_data = get_indicator_details(
            indicator["type"], 
            indicator["value"], 
            API_KEY
        )
        if indicator_data:
            all_results.append(indicator_data)
    
    # Save results
    if all_results:
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            for obj in all_results:
                f.write(json.dumps(obj, ensure_ascii=False) + "\n")
        
        print(f"✅ Saved {len(all_results)} AlienVault OTX indicators to: {OUT_FILE}")
        return True
    else:
        print("❌ No indicator data collected")
        return False

def get_indicator_details(indicator_type, indicator_value, api_key):
    """Get detailed information for a specific indicator"""
    url = f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{indicator_value}/general"
    
    headers = {
        'X-OTX-API-KEY': api_key,
        'Accept': 'application/json'
    }
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            
            result = {
                "indicator_type": indicator_type,
                "indicator_value": indicator_value,
                "pulse_count": data.get("pulse_info", {}).get("count", 0),
                "pulses": data.get("pulse_info", {}).get("pulses", []),
                "base_indicator": data.get("base_indicator", {}),
                "sections": list(data.keys()),
                "source": "alienvault_otx_indicators",
                "_collected_at": datetime.datetime.now().isoformat()
            }
            
            # Add reputation data if available
            if "reputation" in data:
                result["reputation"] = data["reputation"]
            
            # Add geo data if available
            if "geo" in data:
                result["geo"] = data["geo"]
            
            return result
        else:
            return None
            
    except Exception as e:
        print(f"❌ Error fetching indicator {indicator_value}: {e}")
        return None

def fetch_otx_events():
    """Fetch AlienVault OTX events"""
    API_KEY = env("ALIENVAULT_OTX_KEY")
    
    if not API_KEY:
        return False

    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/alienvault_otx"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_events.jsonl")
    
    print("🔍 Fetching AlienVault OTX events...")
    
    url = "https://otx.alienvault.com/api/v1/events"
    
    headers = {
        'X-OTX-API-KEY': API_KEY,
        'Accept': 'application/json'
    }
    
    params = {
        'limit': 30,
        'page': 1
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            events = data.get("results", [])
            
            all_results = []
            for event in events:
                result = {
                    "id": event.get("id", ""),
                    "name": event.get("name", ""),
                    "description": event.get("description", ""),
                    "created": event.get("created", ""),
                    "modified": event.get("modified", ""),
                    "tlp": event.get("tlp", ""),
                    "source": "alienvault_otx_events",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                all_results.append(result)
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} AlienVault OTX events to: {OUT_FILE}")
            return True
            
        else:
            print(f"❌ AlienVault OTX events API error: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching AlienVault OTX events: {e}")
        return False

if __name__ == "__main__":
    fetch_otx_pulses()
    fetch_otx_indicators()
    fetch_otx_events()