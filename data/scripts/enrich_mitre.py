# scripts/enrich_mitre_attack.py
import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl

def enrich_mitre_attack():
    """Enrich MITRE ATT&CK data with additional context and risk scoring"""
    print("Enriching MITRE ATT&CK data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/mitre_attack/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/mitre_attack")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields based on MITRE ATT&CK type
            enriched = record.copy()
            
            # Base enrichment fields
            enrichment_data = {
                'source_trust_level': 'very_high',
                'framework_source': True,
                'standardized_taxonomy': True,
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Type-specific enrichment
            record_type = record.get('type', '')
            raw_data = record.get('raw_data', {})
            
            if record_type == 'mitre_technique':
                # Calculate risk score for techniques
                risk_score = calculate_technique_risk(raw_data)
                enrichment_data.update({
                    'category': 'attack_technique',
                    'tactical_category': raw_data.get('tactic', ''),
                    'platform_coverage': len(raw_data.get('platforms', [])),
                    'complexity_level': assess_technique_complexity(raw_data)
                })
                
            elif record_type == 'mitre_group':
                # Calculate risk score for groups
                risk_score = calculate_group_risk(raw_data)
                enrichment_data.update({
                    'category': 'threat_actor',
                    'alias_count': len(raw_data.get('aliases', [])),
                    'technique_count': len(raw_data.get('techniques', [])),
                    'software_count': len(raw_data.get('software', []))
                })
                
            elif record_type == 'mitre_software':
                # Calculate risk score for software
                risk_score = calculate_software_risk(raw_data)
                enrichment_data.update({
                    'category': 'malware_tool',
                    'software_type': raw_data.get('type', ''),
                    'platform_count': len(raw_data.get('platforms', [])),
                    'technique_count': len(raw_data.get('techniques', []))
                })
                
            elif record_type == 'mitre_mitigation':
                # Calculate value score for mitigations
                risk_score = calculate_mitigation_value(raw_data)
                enrichment_data.update({
                    'category': 'defense_mitigation',
                    'techniques_covered': len(raw_data.get('techniques', [])),
                    'defensive_value': 'high'
                })
            
            enriched['enrichment'] = enrichment_data
            enriched['risk_score'] = risk_score
            
            # Add detection and mitigation context
            enriched['context'] = add_mitre_context(record_type, raw_data)
            
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} MITRE ATT&CK records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching MITRE ATT&CK data: {e}")
        return []

def calculate_technique_risk(raw_data):
    """Calculate risk score for MITRE techniques"""
    score = 50  # Base score
    
    # Adjust based on platforms (more platforms = higher risk)
    platforms = raw_data.get('platforms', [])
    if len(platforms) >= 3:
        score += 20
    elif len(platforms) >= 2:
        score += 10
    
    # Adjust based on permissions required
    permissions = raw_data.get('permissions_required', [])
    if 'Administrator' in permissions or 'SYSTEM' in permissions:
        score += 15
    elif 'User' in permissions:
        score += 5
    
    # Adjust based on defense bypass
    defense_bypassed = raw_data.get('defense_bypassed', [])
    if defense_bypassed:
        score += len(defense_bypassed) * 5
    
    return min(score, 100)

def calculate_group_risk(raw_data):
    """Calculate risk score for MITRE groups"""
    score = 40  # Base score
    
    # More techniques = more sophisticated group
    techniques = raw_data.get('techniques', [])
    if len(techniques) > 20:
        score += 30
    elif len(techniques) > 10:
        score += 20
    elif len(techniques) > 5:
        score += 10
    
    # Multiple aliases = well-known group
    aliases = raw_data.get('aliases', [])
    if len(aliases) > 5:
        score += 15
    
    # Associated with software = more capable
    software = raw_data.get('software', [])
    if software:
        score += len(software) * 5
    
    return min(score, 100)

def calculate_software_risk(raw_data):
    """Calculate risk score for MITRE software"""
    score = 45  # Base score
    
    software_type = raw_data.get('type', '').lower()
    if 'malware' in software_type:
        score += 25
    elif 'tool' in software_type:
        score += 15
    
    # More platforms = wider impact
    platforms = raw_data.get('platforms', [])
    if len(platforms) >= 3:
        score += 20
    
    # More techniques = more versatile
    techniques = raw_data.get('techniques', [])
    if len(techniques) > 10:
        score += 20
    elif len(techniques) > 5:
        score += 10
    
    return min(score, 100)

def calculate_mitigation_value(raw_data):
    """Calculate value score for MITRE mitigations"""
    score = 70  # Base score (mitigations are valuable)
    
    # More techniques covered = more valuable
    techniques = raw_data.get('techniques', [])
    if len(techniques) > 15:
        score += 20
    elif len(techniques) > 8:
        score += 10
    
    return min(score, 100)

def assess_technique_complexity(raw_data):
    """Assess complexity level of a technique"""
    permissions = raw_data.get('permissions_required', [])
    platforms = raw_data.get('platforms', [])
    
    if 'Administrator' in permissions and len(platforms) >= 2:
        return 'high'
    elif 'User' in permissions or len(platforms) >= 2:
        return 'medium'
    else:
        return 'low'

def add_mitre_context(record_type, raw_data):
    """Add contextual information for MITRE data"""
    context = {
        'mitre_framework': 'ATT&CK',
        'reference_url': raw_data.get('url', ''),
        'description_summary': raw_data.get('description', '')[:200] + '...' if raw_data.get('description') else ''
    }
    
    if record_type == 'mitre_technique':
        context['tactical_phase'] = raw_data.get('tactic', '')
        context['platform_support'] = raw_data.get('platforms', [])
        
    elif record_type == 'mitre_group':
        context['primary_aliases'] = raw_data.get('aliases', [])[:3]
        context['technique_count'] = len(raw_data.get('techniques', []))
        
    elif record_type == 'mitre_software':
        context['software_category'] = raw_data.get('type', '')
        context['associated_groups'] = raw_data.get('groups', [])
    
    return context

if __name__ == "__main__":
    enrich_mitre_attack()