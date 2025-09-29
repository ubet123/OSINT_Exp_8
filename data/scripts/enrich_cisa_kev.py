import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def enrich_cisa_kev():
    """Enrich CISA KEV data with additional context"""
    print("Enriching CISA KEV data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/cisa_kev/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/cisa_kev")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields
            enriched = record.copy()
            enriched['enrichment'] = {
                'source_trust_level': 'high',
                'government_source': True,
                'exploitation_status': 'confirmed',
                'priority_level': 'immediate',
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Add risk score based on ransomware use
            risk_score = 90
            if record.get('known_ransomware_use', '').lower() == 'known':
                risk_score = 100
            
            enriched['risk_score'] = risk_score
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} CISA KEV records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching CISA KEV data: {e}")
        return []

if __name__ == "__main__":
    enrich_cisa_kev()