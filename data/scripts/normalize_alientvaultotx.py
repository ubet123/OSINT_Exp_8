# scripts/normalize_alienvault_otx.py
import datetime
import os
import sys
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def normalize_alienvault_otx():
    DATE = datetime.date.today().isoformat()
    
    # Input files
    pulses_file = f"data/raw/alienvault_otx/{DATE}_pulses.jsonl"
    indicators_file = f"data/raw/alienvault_otx/{DATE}_indicators.jsonl"
    events_file = f"data/raw/alienvault_otx/{DATE}_events.jsonl"
    
    # Output file
    out_dir = f"data/processed/alienvault_otx"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    normalized_data = []
    
    # Normalize pulses data
    if os.path.exists(pulses_file):
        pulses_data = read_jsonl(pulses_file)
        for item in pulses_data:
            normalized = {
                "indicator": item.get("id", ""),
                "type": "otx_pulse",
                "timestamp": item.get("created", datetime.datetime.now().isoformat()),
                "source": "alienvault_otx",
                "raw_data": {
                    "name": item.get("name", ""),
                    "description": item.get("description", ""),
                    "author": item.get("author", ""),
                    "tlp": item.get("tlp", ""),
                    "public": item.get("public", False),
                    "indicator_count": item.get("indicator_count", 0),
                    "tags": item.get("tags", []),
                    "targeted_countries": item.get("targeted_countries", []),
                    "adversary": item.get("adversary", ""),
                    "attack_ids": item.get("attack_ids", [])
                },
                "provenance": {
                    "source": "alienvault_otx_pulses",
                    "pulse_id": item.get("id", ""),
                    "collection_time": item.get("_collected_at", "")
                }
            }
            
            # Add indicators if available
            indicators = item.get("indicators", [])
            if indicators:
                normalized["raw_data"]["indicators_sample"] = indicators[:5]  # Limit sample size
            
            normalized_data.append(normalized)
    
    # Normalize indicators data
    if os.path.exists(indicators_file):
        indicators_data = read_jsonl(indicators_file)
        for item in indicators_data:
            normalized = {
                "indicator": item.get("indicator_value", ""),
                "type": f"otx_{item.get('indicator_type', '').lower()}",
                "timestamp": datetime.datetime.now().isoformat(),
                "source": "alienvault_otx",
                "raw_data": {
                    "indicator_type": item.get("indicator_type", ""),
                    "pulse_count": item.get("pulse_count", 0),
                    "reputation": item.get("reputation", {}),
                    "geo": item.get("geo", {}),
                    "sections_available": item.get("sections", [])
                },
                "provenance": {
                    "source": "alienvault_otx_indicators",
                    "collection_time": item.get("_collected_at", "")
                }
            }
            
            # Add pulse information if available
            pulses = item.get("pulses", [])
            if pulses:
                normalized["raw_data"]["related_pulses"] = [
                    {"id": p.get("id", ""), "name": p.get("name", "")} 
                    for p in pulses[:3]  # Limit to 3 pulses
                ]
            
            normalized_data.append(normalized)
    
    # Normalize events data
    if os.path.exists(events_file):
        events_data = read_jsonl(events_file)
        for item in events_data:
            normalized = {
                "indicator": item.get("id", ""),
                "type": "otx_event",
                "timestamp": item.get("created", datetime.datetime.now().isoformat()),
                "source": "alienvault_otx",
                "raw_data": {
                    "name": item.get("name", ""),
                    "description": item.get("description", ""),
                    "tlp": item.get("tlp", "")
                },
                "provenance": {
                    "source": "alienvault_otx_events",
                    "event_id": item.get("id", ""),
                    "collection_time": item.get("_collected_at", "")
                }
            }
            normalized_data.append(normalized)
    
    # Save normalized data
    if normalized_data:
        write_jsonl(out_file, normalized_data)
        print(f"✅ Normalized {len(normalized_data)} AlienVault OTX records to: {out_file}")
        
        # Print sample
        print("📋 Sample normalized AlienVault OTX record:")
        print(json.dumps(normalized_data[0], indent=2))
    else:
        print("❌ No AlienVault OTX data found to normalize")

if __name__ == "__main__":
    normalize_alienvault_otx()