import os
import json
import requests
from datetime import datetime
from dotenv import load_dotenv
from utils2 import ensure_dir, save_jsonl
import time

load_dotenv()

def collect_virustotal():
    """Collect threat intelligence from VirusTotal"""
    print("Collecting VirusTotal data...")
    
    api_key = os.getenv('VIRUSTOTAL_API_KEY')
    if not api_key:
        print("VirusTotal API key not found in environment variables")
        return []
    
    headers = {
        'x-apikey': api_key
    }
    
    # Get recent comments (as an example - you can modify this endpoint)
    url = "https://www.virustotal.com/api/v3/comments"
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        
        if response.status_code == 429:
            print("VirusTotal rate limit exceeded")
            return []
        
        response.raise_for_status()
        data = response.json()
        
        records = []
        comments = data.get('data', [])
        
        for comment in comments[:50]:  # Limit to recent 50 comments
            record = {
                'id': f"vt_comment_{comment.get('id', '')}",
                'type': 'comment',
                'attributes': comment.get('attributes', {}),
                'links': comment.get('links', {}),
                'collection_timestamp': datetime.utcnow().isoformat(),
                'source': 'virustotal'
            }
            records.append(record)
        
        # Save to raw data
        date_str = datetime.now().strftime('%Y-%m-%d')
        output_dir = ensure_dir(f"data/raw/virustotal")
        output_file = f"{output_dir}/{date_str}.jsonl"
        
        save_jsonl(records, output_file)
        print(f"Collected {len(records)} VirusTotal records to {output_file}")
        
        return records
        
    except Exception as e:
        print(f"Error collecting VirusTotal data: {e}")
        return []

if __name__ == "__main__":
    collect_virustotal()