# scripts/collect_mitre_attack.py
import datetime
import requests
import os
import json
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import env, ensure_dir

def fetch_mitre_enterprise_attack():
    """Fetch MITRE ATT&CK Enterprise matrix data from GitHub"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/mitre_attack"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_enterprise_attack.json")
    
    print("🔍 Fetching MITRE ATT&CK Enterprise data...")
    
    # MITRE ATT&CK STIX data from GitHub
    url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    
    try:
        response = requests.get(url, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            
            # Save the complete dataset
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            print(f"✅ Saved MITRE ATT&CK Enterprise data to: {OUT_FILE}")
            
            # Extract and count objects
            objects = data.get("objects", [])
            techniques = [obj for obj in objects if obj.get("type") == "attack-pattern"]
            groups = [obj for obj in objects if obj.get("type") == "intrusion-set"]
            software = [obj for obj in objects if obj.get("type") == "malware" or obj.get("type") == "tool"]
            mitigations = [obj for obj in objects if obj.get("type") == "course-of-action"]
            
            print(f"📊 Extracted:")
            print(f"   - {len(techniques)} techniques")
            print(f"   - {len(groups)} groups")
            print(f"   - {len(software)} software/tools")
            print(f"   - {len(mitigations)} mitigations")
            
            # Also create individual JSONL files for each type
            save_individual_files(OUT_DIR, DATE, techniques, groups, software, mitigations)
            
            return True
            
        else:
            print(f"❌ Failed to fetch MITRE data: HTTP {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching MITRE ATT&CK data: {e}")
        return False

def save_individual_files(out_dir, date, techniques, groups, software, mitigations):
    """Save individual JSONL files for each MITRE object type"""
    
    # Save techniques
    if techniques:
        tech_file = os.path.join(out_dir, f"{date}_techniques.jsonl")
        with open(tech_file, "w", encoding="utf-8") as f:
            for tech in techniques:
                record = {
                    "id": tech.get("id", ""),
                    "name": tech.get("name", ""),
                    "description": tech.get("description", ""),
                    "kill_chain_phases": tech.get("kill_chain_phases", []),
                    "x_mitre_platforms": tech.get("x_mitre_platforms", []),
                    "x_mitre_data_sources": tech.get("x_mitre_data_sources", []),
                    "x_mitre_permissions_required": tech.get("x_mitre_permissions_required", []),
                    "external_references": tech.get("external_references", []),
                    "type": "attack-pattern",
                    "source": "mitre_enterprise_attack",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"✅ Saved {len(techniques)} techniques to: {tech_file}")
    
    # Save groups
    if groups:
        groups_file = os.path.join(out_dir, f"{date}_groups.jsonl")
        with open(groups_file, "w", encoding="utf-8") as f:
            for group in groups:
                record = {
                    "id": group.get("id", ""),
                    "name": group.get("name", ""),
                    "description": group.get("description", ""),
                    "aliases": group.get("aliases", []),
                    "external_references": group.get("external_references", []),
                    "type": "intrusion-set",
                    "source": "mitre_enterprise_attack",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"✅ Saved {len(groups)} groups to: {groups_file}")
    
    # Save software
    if software:
        software_file = os.path.join(out_dir, f"{date}_software.jsonl")
        with open(software_file, "w", encoding="utf-8") as f:
            for sw in software:
                record = {
                    "id": sw.get("id", ""),
                    "name": sw.get("name", ""),
                    "description": sw.get("description", ""),
                    "labels": sw.get("labels", []),
                    "aliases": sw.get("aliases", []),
                    "kill_chain_phases": sw.get("kill_chain_phases", []),
                    "external_references": sw.get("external_references", []),
                    "type": sw.get("type", ""),
                    "source": "mitre_enterprise_attack",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"✅ Saved {len(software)} software/tools to: {software_file}")
    
    # Save mitigations
    if mitigations:
        mitigations_file = os.path.join(out_dir, f"{date}_mitigations.jsonl")
        with open(mitigations_file, "w", encoding="utf-8") as f:
            for mitigation in mitigations:
                record = {
                    "id": mitigation.get("id", ""),
                    "name": mitigation.get("name", ""),
                    "description": mitigation.get("description", ""),
                    "external_references": mitigation.get("external_references", []),
                    "type": "course-of-action",
                    "source": "mitre_enterprise_attack",
                    "_collected_at": datetime.datetime.now().isoformat()
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        print(f"✅ Saved {len(mitigations)} mitigations to: {mitigations_file}")

def fetch_mitre_mobile_attack():
    """Fetch MITRE Mobile ATT&CK data"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/mitre_attack"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_mobile_attack.json")
    
    print("🔍 Fetching MITRE Mobile ATT&CK data...")
    
    url = "https://raw.githubusercontent.com/mitre/cti/master/mobile-attack/mobile-attack.json"
    
    try:
        response = requests.get(url, timeout=30)
        
        if response.status_code == 200:
            data = response.json()
            
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            print(f"✅ Saved MITRE Mobile ATT&CK data to: {OUT_FILE}")
            return True
        else:
            print(f"❌ Failed to fetch Mobile ATT&CK data: HTTP {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching Mobile ATT&CK data: {e}")
        return False

if __name__ == "__main__":
    fetch_mitre_enterprise_attack()
    fetch_mitre_mobile_attack()