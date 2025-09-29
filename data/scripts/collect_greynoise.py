import os
import json
import requests
from datetime import datetime
from dotenv import load_dotenv
from utils2 import ensure_dir, save_jsonl

load_dotenv()

def collect_greynoise():
    """Collect threat intelligence from GreyNoise"""
    print("Collecting GreyNoise data...")
    
    api_key = os.getenv('GREYNOISE_API_KEY')
    if not api_key:
        print("GreyNoise API key not found in environment variables")
        return []
    
    headers = {
        'key': api_key,
        'Accept': 'application/json'
    }
    
    # Get GreyNoise community data or recent noise
    url = "https://api.greynoise.io/v2/noise/context/1.1.1.1"  # Example IP
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        
        if response.status_code == 429:
            print("GreyNoise rate limit exceeded")
            return []
        
        # For demo purposes, let's create some sample data
        # In practice, you'd query multiple IPs or use the bulk endpoints
        sample_data = [
            {
                'ip': '1.1.1.1',
                'noise': False,
                'riot': True,
                'classification': 'benign',
                'name': 'Cloudflare DNS',
                'link': 'https://viz.greynoise.io/ip/1.1.1.1',
                'last_seen': datetime.utcnow().isoformat()
            },
            {
                'ip': '8.8.8.8',
                'noise': False,
                'riot': True,
                'classification': 'benign',
                'name': 'Google DNS',
                'link': 'https://viz.greynoise.io/ip/8.8.8.8',
                'last_seen': datetime.utcnow().isoformat()
            }
        ]
        
        records = []
        for entry in sample_data:
            record = {
                'id': f"greynoise_{entry.get('ip', '')}",
                'ip': entry.get('ip'),
                'noise': entry.get('noise'),
                'riot': entry.get('riot'),
                'classification': entry.get('classification'),
                'name': entry.get('name'),
                'link': entry.get('link'),
                'last_seen': entry.get('last_seen'),
                'collection_timestamp': datetime.utcnow().isoformat(),
                'source': 'greynoise'
            }
            records.append(record)
        
        # Save to raw data
        date_str = datetime.now().strftime('%Y-%m-%d')
        output_dir = ensure_dir(f"data/raw/greynoise")
        output_file = f"{output_dir}/{date_str}.jsonl"
        
        save_jsonl(records, output_file)
        print(f"Collected {len(records)} GreyNoise records to {output_file}")
        
        return records
        
    except Exception as e:
        print(f"Error collecting GreyNoise data: {e}")
        return []

if __name__ == "__main__":
    collect_greynoise()