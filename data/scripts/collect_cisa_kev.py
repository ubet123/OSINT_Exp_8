import os
import json
import requests
from datetime import datetime
from dotenv import load_dotenv
from utils2 import ensure_dir, save_jsonl

load_dotenv()

def collect_cisa_kev():
    """Collect CISA Known Exploited Vulnerabilities"""
    print("Collecting CISA KEV data...")
    
    # CISA KEV API (no API key required)
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    
    try:
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        vulnerabilities = data.get('vulnerabilities', [])
        
        # Prepare records
        records = []
        for vuln in vulnerabilities:
            record = {
                'id': f"cisa_kev_{vuln.get('cveID', '')}",
                'cve_id': vuln.get('cveID'),
                'vendor_project': vuln.get('vendorProject'),
                'product': vuln.get('product'),
                'vulnerability_name': vuln.get('vulnerabilityName'),
                'date_added': vuln.get('dateAdded'),
                'short_description': vuln.get('shortDescription'),
                'required_action': vuln.get('requiredAction'),
                'due_date': vuln.get('dueDate'),
                'known_ransomware_campaign_use': vuln.get('knownRansomwareCampaignUse'),
                'notes': vuln.get('notes'),
                'collection_timestamp': datetime.utcnow().isoformat(),
                'source': 'cisa_kev'
            }
            records.append(record)
        
        # Save to raw data
        date_str = datetime.now().strftime('%Y-%m-%d')
        output_dir = ensure_dir(f"data/raw/cisa_kev")
        output_file = f"{output_dir}/{date_str}.jsonl"
        
        save_jsonl(records, output_file)
        print(f"Collected {len(records)} CISA KEV records to {output_file}")
        
        return records
        
    except Exception as e:
        print(f"Error collecting CISA KEV data: {e}")
        return []

if __name__ == "__main__":
    collect_cisa_kev()