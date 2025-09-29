import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def normalize_virustotal():
    """Normalize VirusTotal data to common schema"""
    print("Normalizing VirusTotal data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/raw/virustotal/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed/virustotal")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        normalized_records = []
        
        for record in records:
            attributes = record.get('attributes', {})
            
            normalized = {
                'id': record['id'],
                'indicator': attributes.get('text', ''),
                'indicator_type': 'comment',  # Could be file_hash, url, etc.
                'source': 'virustotal',
                'timestamp': record['collection_timestamp'],
                'last_seen': attributes.get('date', ''),
                'confidence': 0.7,
                'severity': 'medium',
                'votes': attributes.get('votes', {}),
                'tags': attributes.get('tags', []),
                'raw_data': record
            }
            normalized_records.append(normalized)
        
        save_jsonl(normalized_records, output_file)
        print(f"Normalized {len(normalized_records)} VirusTotal records to {output_file}")
        
        return normalized_records
        
    except Exception as e:
        print(f"Error normalizing VirusTotal data: {e}")
        return []

if __name__ == "__main__":
    normalize_virustotal()