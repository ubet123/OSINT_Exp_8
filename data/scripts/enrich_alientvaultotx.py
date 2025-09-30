# scripts/enrich_alienvault_otx.py
import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def enrich_alienvault_otx():
    """Enrich AlienVault OTX data with additional context and risk scoring"""
    print("Enriching AlienVault OTX data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/alienvault_otx/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/alienvault_otx")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields
            enriched = record.copy()
            
            # Base enrichment fields
            enrichment_data = {
                'source_trust_level': 'high',
                'community_based': True,
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Type-specific enrichment
            record_type = record.get('type', '')
            raw_data = record.get('raw_data', {})
            
            if record_type == 'otx_pulse':
                risk_score = calculate_pulse_risk(raw_data)
                enrichment_data.update({
                    'category': 'threat_intel_pulse',
                    'author_reputation': 'community',
                    'pulse_activity': assess_pulse_activity(raw_data),
                    'threat_level': assess_threat_level(raw_data)
                })
                
            elif record_type.startswith('otx_'):
                # Handle indicator types (ipv4, domain, hostname, etc.)
                risk_score = calculate_indicator_risk(raw_data)
                indicator_type = record_type.replace('otx_', '')
                enrichment_data.update({
                    'category': 'ioc',
                    'ioc_type': indicator_type,
                    'reputation_score': raw_data.get('reputation', {}).get('reputation', 0),
                    'pulse_validation': raw_data.get('pulse_count', 0)
                })
                
            elif record_type == 'otx_event':
                risk_score = calculate_event_risk(raw_data)
                enrichment_data.update({
                    'category': 'security_event',
                    'tlp_level': raw_data.get('tlp', 'unknown')
                })
            
            enriched['enrichment'] = enrichment_data
            enriched['risk_score'] = risk_score
            
            # Add context
            enriched['context'] = add_otx_context(record_type, raw_data)
            
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} AlienVault OTX records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching AlienVault OTX data: {e}")
        return []

def calculate_pulse_risk(raw_data):
    """Calculate risk score for OTX pulses"""
    score = 50  # Base score
    
    # More indicators = more comprehensive threat intel
    indicator_count = raw_data.get('indicator_count', 0)
    if indicator_count > 50:
        score += 25
    elif indicator_count > 20:
        score += 15
    elif indicator_count > 5:
        score += 5
    
    # TLP level affects risk
    tlp = raw_data.get('tlp', '').upper()
    if tlp == 'RED':
        score += 20
    elif tlp == 'AMBER':
        score += 10
    
    # Targeted countries indicates sophistication
    targeted_countries = raw_data.get('targeted_countries', [])
    if targeted_countries:
        score += len(targeted_countries) * 2
    
    # MITRE ATT&CK IDs indicate well-defined TTPs
    attack_ids = raw_data.get('attack_ids', [])
    if attack_ids:
        score += len(attack_ids) * 5
    
    return min(score, 100)

def calculate_indicator_risk(raw_data):
    """Calculate risk score for OTX indicators"""
    score = 40  # Base score
    
    # Pulse count indicates how many sources flagged this
    pulse_count = raw_data.get('pulse_count', 0)
    if pulse_count > 10:
        score += 40
    elif pulse_count > 5:
        score += 25
    elif pulse_count > 1:
        score += 15
    elif pulse_count == 1:
        score += 5
    
    # Reputation score from OTX
    reputation = raw_data.get('reputation', {}).get('reputation', 0)
    if reputation < 0:
        score += abs(reputation) * 2
    
    return min(score, 100)

def calculate_event_risk(raw_data):
    """Calculate risk score for OTX events"""
    score = 60  # Base score (events are typically important)
    
    # TLP level affects importance
    tlp = raw_data.get('tlp', '').upper()
    if tlp == 'RED':
        score += 30
    elif tlp == 'AMBER':
        score += 15
    
    return min(score, 100)

def assess_pulse_activity(raw_data):
    """Assess how active/current a pulse is"""
    # This would normally use timestamps, but for now use indicator count
    indicator_count = raw_data.get('indicator_count', 0)
    if indicator_count > 30:
        return 'high'
    elif indicator_count > 10:
        return 'medium'
    else:
        return 'low'

def assess_threat_level(raw_data):
    """Assess threat level based on pulse characteristics"""
    tags = raw_data.get('tags', [])
    attack_ids = raw_data.get('attack_ids', [])
    
    if any('apt' in tag.lower() for tag in tags) or attack_ids:
        return 'advanced'
    elif any('malware' in tag.lower() for tag in tags):
        return 'malicious'
    else:
        return 'suspicious'

def add_otx_context(record_type, raw_data):
    """Add contextual information for OTX data"""
    context = {
        'source_platform': 'AlienVault OTX',
        'community_driven': True
    }
    
    if record_type == 'otx_pulse':
        context.update({
            'indicator_count': raw_data.get('indicator_count', 0),
            'tag_categories': raw_data.get('tags', [])[:5],
            'targeting_scope': raw_data.get('targeted_countries', [])
        })
        
    elif record_type.startswith('otx_'):
        context.update({
            'validation_sources': raw_data.get('pulse_count', 0),
            'reputation_score': raw_data.get('reputation', {}).get('reputation', 0),
            'data_sections': raw_data.get('sections_available', [])
        })
    
    return context

if __name__ == "__main__":
    enrich_alienvault_otx()