import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def enrich_virustotal():
    """Enrich VirusTotal data with additional context"""
    print("Enriching VirusTotal data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/virustotal/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/virustotal")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields
            enriched = record.copy()
            
            votes = record.get('votes', {})
            harmless = votes.get('harmless', 0)
            malicious = votes.get('malicious', 0)
            
            # Calculate confidence based on votes
            total_votes = harmless + malicious
            if total_votes > 0:
                confidence = malicious / total_votes
            else:
                confidence = 0.5
            
            enriched['enrichment'] = {
                'source_trust_level': 'medium',
                'community_rating': confidence,
                'harmless_votes': harmless,
                'malicious_votes': malicious,
                'total_votes': total_votes,
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Update risk score
            enriched['risk_score'] = int(confidence * 100)
            enriched['confidence'] = confidence
            
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} VirusTotal records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching VirusTotal data: {e}")
        return []

if __name__ == "__main__":
    enrich_virustotal()