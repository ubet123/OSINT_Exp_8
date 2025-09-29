import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def enrich_greynoise():
    """Enrich GreyNoise data with additional context"""
    print("Enriching GreyNoise data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/greynoise/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/greynoise")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields
            enriched = record.copy()
            
            classification = record.get('classification', 'unknown')
            is_noise = record.get('noise', False)
            is_riot = record.get('riot', False)
            
            # Calculate risk score
            if classification == 'malicious':
                risk_score = 90
            elif is_noise:
                risk_score = 60
            elif is_riot:
                risk_score = 10
            else:
                risk_score = 30
            
            enriched['enrichment'] = {
                'source_trust_level': 'high',
                'classification': classification,
                'noise': is_noise,
                'riot': is_riot,
                'threat_name': record.get('name', ''),
                'reference_link': record.get('link', ''),
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            enriched['risk_score'] = risk_score
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} GreyNoise records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching GreyNoise data: {e}")
        return []

if __name__ == "__main__":
    enrich_greynoise()