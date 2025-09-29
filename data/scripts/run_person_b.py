#!/usr/bin/env python3
"""
Master runner script for Person B - APIs 5-8
CISA KEV, VirusTotal, GreyNoise
"""

import sys
import os
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def run_pipeline():
    """Run complete pipeline for all 4 APIs"""
    print("=" * 60)
    print("PERSON B - Threat Intelligence Pipeline")
    print("APIs: CISA KEV, VirusTotal, GreyNoise")
    print("=" * 60)
    
    # Collection
    print("\n📥 STEP 1: COLLECTION")
    from collect_cisa_kev import collect_cisa_kev
    from collect_virustotal import collect_virustotal
    from collect_greynoise import collect_greynoise
    
    cisa_data = collect_cisa_kev()
    vt_data = collect_virustotal()
    grey_data = collect_greynoise()
    
    # Normalization
    print("\n🔄 STEP 2: NORMALIZATION")
    from normalize_cisa_kev import normalize_cisa_kev
    from normalize_virustotal import normalize_virustotal
    from normalize_greynoise import normalize_greynoise
    
    norm_cisa = normalize_cisa_kev()
    norm_vt = normalize_virustotal()
    norm_grey = normalize_greynoise()
    
    # Enrichment
    print("\n🎯 STEP 3: ENRICHMENT")
    from enrich_cisa_kev import enrich_cisa_kev
    from enrich_virustotal import enrich_virustotal
    from enrich_greynoise import enrich_greynoise
    
    enrich_cisa = enrich_cisa_kev()
    enrich_vt = enrich_virustotal()
    enrich_grey = enrich_greynoise()
    
    # Summary
    print("\n" + "=" * 60)
    print("📊 PIPELINE COMPLETED - SUMMARY")
    print("=" * 60)
    print(f"CISA KEV: {len(cisa_data)} raw → {len(norm_cisa)} normalized → {len(enrich_cisa)} enriched")
    print(f"VirusTotal: {len(vt_data)} raw → {len(norm_vt)} normalized → {len(enrich_vt)} enriched")
    print(f"GreyNoise: {len(grey_data)} raw → {len(norm_grey)} normalized → {len(enrich_grey)} enriched")
    
    total_enriched = len(enrich_cisa) + len(enrich_vt)  + len(enrich_grey)
    print(f"\n🎯 TOTAL ENRICHED RECORDS: {total_enriched}")
    print("✅ Ready for aggregation and correlation!")
    
    return total_enriched

if __name__ == "__main__":
    run_pipeline()