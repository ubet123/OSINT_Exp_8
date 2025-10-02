#!/usr/bin/env python3
"""
Master runner script for Person A - APIs 1-3
AlienVault OTX, MITRE ATT&CK, Spamhaus
"""

import sys
import os
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def run_pipeline():
    """Run complete pipeline for all 3 APIs"""
    print("=" * 60)
    print("PERSON A - Threat Intelligence Pipeline")
    print("APIs: AlienVault OTX, MITRE ATT&CK, Spamhaus")
    print("=" * 60)
    
    # Collection
    print("\n📥 STEP 1: COLLECTION")
    from collect_alientvaultotx import fetch_otx_pulses, fetch_otx_indicators, fetch_otx_events
    from collect_mitre import fetch_mitre_enterprise_attack, fetch_mitre_mobile_attack
    from collect_Spamhaus import fetch_spamhaus_drop, fetch_spamhaus_edrop, fetch_spamhaus_dropv6, generate_spamhaus_statistics
    
    # AlienVault OTX Collection
    print("\n  AlienVault OTX:")
    otx_pulses = fetch_otx_pulses()
    otx_indicators = fetch_otx_indicators()
    otx_events = fetch_otx_events()
    
    # MITRE ATT&CK Collection
    print("\n  MITRE ATT&CK:")
    mitre_enterprise = fetch_mitre_enterprise_attack()
    mitre_mobile = fetch_mitre_mobile_attack()
    
    # Spamhaus Collection
    print("\n  Spamhaus:")
    spamhaus_drop = fetch_spamhaus_drop()
    spamhaus_edrop = fetch_spamhaus_edrop()
    spamhaus_dropv6 = fetch_spamhaus_dropv6()
    spamhaus_stats = generate_spamhaus_statistics()
    
    # Normalization
    print("\n🔄 STEP 2: NORMALIZATION")
    from normalize_alientvaultotx import normalize_alienvault_otx
    from normalize_mitre import normalize_mitre_attack
    from normalize_Spamhaus import normalize_spamhaus
    
    norm_otx = normalize_alienvault_otx()
    norm_mitre = normalize_mitre_attack()
    norm_spamhaus = normalize_spamhaus()
    
    # Enrichment
    print("\n🎯 STEP 3: ENRICHMENT")
    from enrich_alientvaultotx import enrich_alienvault_otx
    from enrich_mitre import enrich_mitre_attack
    from enrich_Spamhaus import enrich_spamhaus
    
    enrich_otx = enrich_alienvault_otx()
    enrich_mitre = enrich_mitre_attack()
    enrich_spamhaus = enrich_spamhaus()
    
    # Summary
    print("\n" + "=" * 60)
    print("📊 PIPELINE COMPLETED - SUMMARY")
    print("=" * 60)
    print(f"AlienVault OTX: {len(norm_otx)} normalized → {len(enrich_otx)} enriched")
    print(f"MITRE ATT&CK: {len(norm_mitre)} normalized → {len(enrich_mitre)} enriched")
    print(f"Spamhaus: {len(norm_spamhaus)} normalized → {len(enrich_spamhaus)} enriched")
    
    total_enriched = len(enrich_otx) + len(enrich_mitre) + len(enrich_spamhaus)
    print(f"\n🎯 TOTAL ENRICHED RECORDS: {total_enriched}")
    print("✅ Ready for aggregation and correlation!")
    
    return total_enriched

if __name__ == "__main__":
    run_pipeline()
