import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def normalize_greynoise():
    """Normalize GreyNoise data to common schema"""
    print("Normalizing GreyNoise data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/raw/greynoise/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed/greynoise")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        normalized_records = []
        
        for record in records:
            # Determine severity based on classification
            classification = record.get('classification', 'unknown')
            if classification == 'malicious':
                severity = 'high'
                confidence = 0.9
            elif classification == 'benign':
                severity = 'low'
                confidence = 0.8
            else:
                severity = 'medium'
                confidence = 0.5
            
            normalized = {
                'id': record['id'],
                'indicator': record['ip'],
                'indicator_type': 'ip',
                'source': 'greynoise',
                'timestamp': record['collection_timestamp'],
                'last_seen': record['last_seen'],
                'confidence': confidence,
                'severity': severity,
                'noise': record.get('noise', False),
                'riot': record.get('riot', False),
                'classification': classification,
                'name': record.get('name', ''),
                'link': record.get('link', ''),
                'raw_data': record
            }
            normalized_records.append(normalized)
        
        save_jsonl(normalized_records, output_file)
        print(f"Normalized {len(normalized_records)} GreyNoise records to {output_file}")
        
        return normalized_records
        
    except Exception as e:
        print(f"Error normalizing GreyNoise data: {e}")
        return []

if __name__ == "__main__":
    normalize_greynoise()