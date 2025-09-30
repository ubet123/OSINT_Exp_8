# scripts/enrich_spamhaus.py
import json
from datetime import datetime
from utils2 import ensure_dir, save_jsonl, load_jsonl
import ipaddress

def enrich_spamhaus():
    """Enrich Spamhaus data with additional context and risk scoring"""
    print("Enriching Spamhaus data...")
    
    date_str = datetime.now().strftime('%Y-%m-%d')
    input_file = f"data/processed/spamhaus/{date_str}.jsonl"
    output_dir = ensure_dir(f"data/processed_enriched/spamhaus")
    output_file = f"{output_dir}/{date_str}.jsonl"
    
    try:
        records = load_jsonl(input_file)
        enriched_records = []
        
        for record in records:
            # Add enrichment fields
            enriched = record.copy()
            
            # Base enrichment fields
            enrichment_data = {
                'source_trust_level': 'very_high',
                'reputation_source': 'authoritative',
                'enrichment_timestamp': datetime.utcnow().isoformat()
            }
            
            # Type-specific enrichment
            record_type = record.get('type', '')
            raw_data = record.get('raw_data', {})
            
            if record_type.startswith('spamhaus_'):
                risk_score = calculate_blocklist_risk(raw_data)
                enrichment_data.update({
                    'category': 'network_blocklist',
                    'list_authority': 'spamhaus',
                    'threat_category': 'malicious_netblock',
                    'recommended_action': 'block'
                })
                
            elif record_type == 'statistics':
                risk_score = calculate_statistics_risk(raw_data)
                enrichment_data.update({
                    'category': 'threat_intelligence_stats',
                    'data_quality': 'authoritative',
                    'coverage_scope': 'global'
                })
                
            elif record_type == 'ip_check_result':
                risk_score = calculate_ip_check_risk(raw_data)
                enrichment_data.update({
                    'category': 'ip_reputation_check',
                    'check_result': 'blocked' if raw_data.get('found_in_lists') else 'clean',
                    'confidence_level': 'very_high'
                })
            
            enriched['enrichment'] = enrichment_data
            enriched['risk_score'] = risk_score
            
            # Add context
            enriched['context'] = add_spamhaus_context(record_type, raw_data)
            
            enriched_records.append(enriched)
        
        save_jsonl(enriched_records, output_file)
        print(f"Enriched {len(enriched_records)} Spamhaus records to {output_file}")
        
        return enriched_records
        
    except Exception as e:
        print(f"Error enriching Spamhaus data: {e}")
        return []

def calculate_blocklist_risk(raw_data):
    """Calculate risk score for Spamhaus blocklist entries"""
    score = 90  # Base score (Spamhaus lists are high confidence)
    
    # DROP lists are for confirmed malicious netblocks
    list_type = raw_data.get('list_type', '').upper()
    if 'EDROP' in list_type:
        score += 5  # Extended DROP might be even more critical
    
    # Larger networks pose greater risk
    network_size = raw_data.get('network_size', 1)
    if network_size > 65536:  # /16 or larger
        score += 5
    elif network_size > 256:   # /24 or larger
        score += 2
    
    # Global IP ranges are more dangerous than private
    if raw_data.get('is_global', False):
        score += 3
    
    return min(score, 100)

def calculate_statistics_risk(raw_data):
    """Calculate risk score based on Spamhaus statistics"""
    score = 60  # Base score
    
    # More blocked networks indicate larger threat landscape
    total_entries = raw_data.get('total_entries', 0)
    if total_entries > 1000:
        score += 20
    elif total_entries > 500:
        score += 15
    elif total_entries > 100:
        score += 10
    
    # Presence of IPv6 blocks indicates modern threat coverage
    ipv6_networks = raw_data.get('ipv6_networks', 0)
    if ipv6_networks > 0:
        score += 5
    
    return min(score, 100)

def calculate_ip_check_risk(raw_data):
    """Calculate risk score for IP check results"""
    if raw_data.get('found_in_lists', False):
        return 95  # IP is in Spamhaus blocklist - very high risk
    else:
        return 20  # IP not found - low risk but not zero

def add_spamhaus_context(record_type, raw_data):
    """Add contextual information for Spamhaus data"""
    context = {
        'source_platform': 'Spamhaus',
        'reputation_authority': 'industry_standard',
        'data_freshness': 'daily_updated'
    }
    
    if record_type.startswith('spamhaus_'):
        context.update({
            'list_type': raw_data.get('list_type', ''),
            'network_scope': f"{raw_data.get('network_size', 0)} addresses",
            'ip_version': raw_data.get('ip_version', 4),
            'global_scope': raw_data.get('is_global', False)
        })
        
    elif record_type == 'statistics':
        context.update({
            'total_blocked_networks': raw_data.get('total_entries', 0),
            'list_breakdown': raw_data.get('by_list_type', {}),
            'ipv4_coverage': raw_data.get('ipv4_networks', 0),
            'ipv6_coverage': raw_data.get('ipv6_networks', 0)
        })
        
    elif record_type == 'ip_check_result':
        context.update({
            'blocklist_match': raw_data.get('found_in_lists', False),
            'match_count': raw_data.get('matched_entries_count', 0),
            'ip_type': f"IPv{raw_data.get('ip_version', 4)}"
        })
    
    return context

if __name__ == "__main__":
    enrich_spamhaus()