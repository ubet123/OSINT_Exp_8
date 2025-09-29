import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def normalize_cisa_kev():
    """Normalize CISA KEV data to common schema"""
    print("Normalizing CISA KEV data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/raw/cisa_kev/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed/cisa_kev")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        normalized_records = []
        
        for record in records:
            normalized = {
                'id': record['id'],
                'indicator': record['cve_id'],
                'indicator_type': 'cve',
                'source': 'cisa_kev',
                'timestamp': record['collection_timestamp'],
                'last_seen': record['date_added'],
                'confidence': 1.0,  # High confidence for CISA KEV
                'severity': 'critical',
                'description': record['short_description'],
                'vendor': record['vendor_project'],
                'product': record['product'],
                'required_action': record['required_action'],
                'known_ransomware_use': record['known_ransomware_campaign_use'],
                'raw_data': record
            }
            normalized_records.append(normalized)
        
        save_jsonl(normalized_records, output_file)
        print(f"Normalized {len(normalized_records)} CISA KEV records to {output_file}")
        
        return normalized_records
        
    except Exception as e:
        print(f"Error normalizing CISA KEV data: {e}")
        return []

if __name__ == "__main__":
    normalize_cisa_kev()