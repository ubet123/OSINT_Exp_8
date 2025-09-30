# scripts/normalize_mitre_attack.py
import datetime
import os
import sys
import json

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def normalize_mitre_attack():
    DATE = datetime.date.today().isoformat()
    
    # Input files (now using the correct JSONL files)
    input_files = {
        "techniques": f"data/raw/mitre_attack/{DATE}_techniques.jsonl",
        "groups": f"data/raw/mitre_attack/{DATE}_groups.jsonl", 
        "software": f"data/raw/mitre_attack/{DATE}_software.jsonl",
        "mitigations": f"data/raw/mitre_attack/{DATE}_mitigations.jsonl"
    }
    
    # Output file
    out_dir = f"data/processed/mitre_attack"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    normalized_data = []
    files_found = 0
    
    for file_type, file_path in input_files.items():
        if os.path.exists(file_path):
            print(f"📁 Processing {file_type} from: {file_path}")
            files_found += 1
            
            file_data = read_jsonl(file_path)
            print(f"   Found {len(file_data)} {file_type} records")
            
            for item in file_data:
                normalized = create_normalized_record(item, file_type)
                if normalized:
                    normalized_data.append(normalized)
        else:
            print(f"⚠️  File not found (this is normal if collection failed): {file_path}")
    
    # Save normalized data
    if normalized_data:
        write_jsonl(out_file, normalized_data)
        print(f"✅ Normalized {len(normalized_data)} MITRE ATT&CK records from {files_found} files to: {out_file}")
        
        # Print sample
        if normalized_data:
            print("📋 Sample normalized MITRE ATT&CK record:")
            print(json.dumps(normalized_data[0], indent=2))
    else:
        print(f"❌ No MITRE ATT&CK data found to normalize")

def create_normalized_record(item, file_type):
    """Create a normalized record from MITRE STIX data"""
    try:
        # Base normalized structure
        normalized = {
            "indicator": item.get("id", ""),
            "type": f"mitre_{file_type[:-1]}",  # Remove 's' from plural
            "timestamp": item.get("_collected_at", datetime.datetime.now().isoformat()),
            "source": "mitre_attack",
            "raw_data": {
                "name": item.get("name", ""),
                "description": item.get("description", ""),
                "stix_type": item.get("type", "")
            },
            "provenance": {
                "source": f"mitre_enterprise_attack",
                "collection_time": item.get("_collected_at", "")
            }
        }
        
        # Add external references (URLs)
        ext_refs = item.get("external_references", [])
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack":
                normalized["raw_data"]["mitre_url"] = ref.get("url", "")
                normalized["raw_data"]["mitre_id"] = ref.get("external_id", "")
        
        # Type-specific fields
        if file_type == "techniques":
            normalized["raw_data"].update({
                "kill_chain_phases": item.get("kill_chain_phases", []),
                "platforms": item.get("x_mitre_platforms", []),
                "data_sources": item.get("x_mitre_data_sources", []),
                "permissions_required": item.get("x_mitre_permissions_required", [])
            })
        elif file_type == "groups":
            normalized["raw_data"].update({
                "aliases": item.get("aliases", [])
            })
        elif file_type == "software":
            normalized["raw_data"].update({
                "software_type": item.get("type", ""),
                "labels": item.get("labels", []),
                "aliases": item.get("aliases", [])
            })
        elif file_type == "mitigations":
            # Mitigations don't have additional special fields in STIX
            pass
            
        return normalized
        
    except Exception as e:
        print(f"❌ Error normalizing {file_type} record: {e}")
        return None

if __name__ == "__main__":
    normalize_mitre_attack()