# scripts/aggregate_data.py
import datetime
import os
import sys
import json
from collections import defaultdict, Counter

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def aggregate_data():
    """Aggregate data from Shodan and AbuseIPDB"""
    DATE = datetime.date.today().isoformat()
    
    # Input files
    shodan_file = f"data/processed_enriched/shodan/{DATE}.jsonl"
    abuseipdb_file = f"data/processed/abuseipdb/{DATE}.jsonl"
    
    # Output directory
    out_dir = f"data/aggregated"
    ensure_dir(out_dir)
    
    print("🔗 Aggregating Shodan and AbuseIPDB data...")
    
    # Read data from both sources
    shodan_data = read_jsonl(shodan_file) if os.path.exists(shodan_file) else []
    abuseipdb_data = read_jsonl(abuseipdb_file) if os.path.exists(abuseipdb_file) else []
    
    print(f"📊 Sources loaded:")
    print(f"   Shodan: {len(shodan_data)} records")
    print(f"   AbuseIPDB: {len(abuseipdb_data)} records")
    
    # Perform various aggregations
    aggregations = {}
    
    # 1. Aggregate by IP and risk level
    aggregations["by_risk_level"] = aggregate_by_risk_level(shodan_data, abuseipdb_data)
    
    # 2. Aggregate by country
    aggregations["by_country"] = aggregate_by_country(shodan_data, abuseipdb_data)
    
    # 3. Aggregate by service/port
    aggregations["by_service"] = aggregate_by_service(shodan_data)
    
    # 4. Aggregate by reputation score
    aggregations["by_reputation"] = aggregate_by_reputation(shodan_data, abuseipdb_data)
    
    # 5. Combined threat indicators
    aggregations["combined_threats"] = combine_threat_indicators(shodan_data, abuseipdb_data)
    
    # 6. Timeline analysis
    aggregations["timeline"] = aggregate_by_timeline(shodan_data, abuseipdb_data)
    
    # Save all aggregations
    for agg_name, agg_data in aggregations.items():
        output_file = os.path.join(out_dir, f"{DATE}_{agg_name}.json")
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(agg_data, f, indent=2, ensure_ascii=False)
        print(f"✅ Saved {agg_name} aggregation: {output_file}")
    
    # Generate summary report
    generate_summary_report(aggregations, DATE, out_dir)
    
    print(f"\n🎯 Aggregation completed! Check data/aggregated/ folder for results")

def aggregate_by_risk_level(shodan_data, abuseipdb_data):
    """Aggregate data by risk level"""
    risk_aggregation = {
        "high_risk": [],
        "medium_risk": [], 
        "low_risk": [],
        "unknown_risk": []
    }
    
    # Process Shodan data with enrichment
    for item in shodan_data:
        risk_info = {
            "indicator": item.get("indicator", ""),
            "source": "shodan",
            "type": item.get("type", ""),
            "port": item.get("raw_data", {}).get("port", ""),
            "organization": item.get("raw_data", {}).get("organization", "")
        }
        
        # Determine risk level from enrichment
        if "enrichment" in item:
            reputation = item["enrichment"].get("reputation", "unknown")
            risk_score = item["enrichment"].get("risk_score", 0)
            
            risk_info["reputation"] = reputation
            risk_info["risk_score"] = risk_score
            risk_info["country"] = item["enrichment"].get("country", "")
            risk_info["categories"] = item["enrichment"].get("categories", [])
            
            if reputation == "malicious" or risk_score > 80:
                risk_aggregation["high_risk"].append(risk_info)
            elif reputation == "suspicious" or risk_score > 30:
                risk_aggregation["medium_risk"].append(risk_info)
            else:
                risk_aggregation["low_risk"].append(risk_info)
        else:
            risk_info["reputation"] = "unknown"
            risk_aggregation["unknown_risk"].append(risk_info)
    
    # Process AbuseIPDB data
    for item in abuseipdb_data:
        risk_info = {
            "indicator": item.get("indicator", ""),
            "source": "abuseipdb", 
            "type": item.get("type", ""),
            "abuse_score": item.get("raw_data", {}).get("abuse_confidence_score", 0),
            "total_reports": item.get("raw_data", {}).get("total_reports", 0),
            "country": item.get("raw_data", {}).get("country_code", "")
        }
        
        abuse_score = risk_info["abuse_score"]
        if abuse_score > 80:
            risk_aggregation["high_risk"].append(risk_info)
        elif abuse_score > 30:
            risk_aggregation["medium_risk"].append(risk_info)
        else:
            risk_aggregation["low_risk"].append(risk_info)
    
    # Add counts - FIXED: Create a copy of keys to avoid modification during iteration
    risk_levels = list(risk_aggregation.keys())
    for risk_level in risk_levels:
        if risk_level.endswith('_risk'):  # Only add counts for risk levels, not the count fields themselves
            risk_aggregation[f"{risk_level}_count"] = len(risk_aggregation[risk_level])
    
    return risk_aggregation

def aggregate_by_country(shodan_data, abuseipdb_data):
    """Aggregate data by country"""
    country_aggregation = {
        "shodan_by_country": defaultdict(list),
        "abuseipdb_by_country": defaultdict(list),
        "combined_by_country": defaultdict(lambda: {"shodan_count": 0, "abuseipdb_count": 0, "total_count": 0})
    }
    
    # Shodan data by country
    for item in shodan_data:
        country = item.get("raw_data", {}).get("country", "Unknown")
        if "enrichment" in item and item["enrichment"].get("country"):
            country = item["enrichment"]["country"]
        
        country_aggregation["shodan_by_country"][country].append({
            "indicator": item.get("indicator", ""),
            "port": item.get("raw_data", {}).get("port", ""),
            "organization": item.get("raw_data", {}).get("organization", ""),
            "risk_score": item.get("enrichment", {}).get("risk_score", 0) if "enrichment" in item else 0
        })
        
        country_aggregation["combined_by_country"][country]["shodan_count"] += 1
        country_aggregation["combined_by_country"][country]["total_count"] += 1
    
    # AbuseIPDB data by country
    for item in abuseipdb_data:
        country = item.get("raw_data", {}).get("country_code", "Unknown")
        
        country_aggregation["abuseipdb_by_country"][country].append({
            "indicator": item.get("indicator", ""),
            "abuse_score": item.get("raw_data", {}).get("abuse_confidence_score", 0),
            "total_reports": item.get("raw_data", {}).get("total_reports", 0),
            "isp": item.get("raw_data", {}).get("isp", "")
        })
        
        country_aggregation["combined_by_country"][country]["abuseipdb_count"] += 1
        country_aggregation["combined_by_country"][country]["total_count"] += 1
    
    # Convert defaultdict to regular dict for JSON serialization
    country_aggregation["shodan_by_country"] = dict(country_aggregation["shodan_by_country"])
    country_aggregation["abuseipdb_by_country"] = dict(country_aggregation["abuseipdb_by_country"])
    country_aggregation["combined_by_country"] = dict(country_aggregation["combined_by_country"])
    
    # Add top countries
    country_aggregation["top_countries_by_threats"] = sorted(
        country_aggregation["combined_by_country"].items(),
        key=lambda x: x[1]["total_count"],
        reverse=True
    )[:10]
    
    return country_aggregation

def aggregate_by_service(shodan_data):
    """Aggregate Shodan data by service/port"""
    service_aggregation = {
        "by_port": defaultdict(list),
        "by_organization": defaultdict(list),
        "service_statistics": defaultdict(lambda: {"count": 0, "unique_ips": set()})
    }
    
    for item in shodan_data:
        port = item.get("raw_data", {}).get("port", "unknown")
        org = item.get("raw_data", {}).get("organization", "unknown")
        ip = item.get("indicator", "")
        
        # Aggregate by port
        service_aggregation["by_port"][str(port)].append({
            "indicator": ip,
            "organization": org,
            "country": item.get("raw_data", {}).get("country", "unknown"),
            "risk_score": item.get("enrichment", {}).get("risk_score", 0) if "enrichment" in item else 0
        })
        
        # Aggregate by organization
        service_aggregation["by_organization"][org].append({
            "indicator": ip,
            "port": port,
            "country": item.get("raw_data", {}).get("country", "unknown")
        })
        
        # Service statistics
        service_aggregation["service_statistics"][str(port)]["count"] += 1
        service_aggregation["service_statistics"][str(port)]["unique_ips"].add(ip)
    
    # Convert sets to counts for statistics
    for port in service_aggregation["service_statistics"]:
        service_aggregation["service_statistics"][port]["unique_ip_count"] = len(
            service_aggregation["service_statistics"][port]["unique_ips"]
        )
        del service_aggregation["service_statistics"][port]["unique_ips"]
    
    # Convert defaultdict to regular dict
    service_aggregation["by_port"] = dict(service_aggregation["by_port"])
    service_aggregation["by_organization"] = dict(service_aggregation["by_organization"])
    service_aggregation["service_statistics"] = dict(service_aggregation["service_statistics"])
    
    # Add top services
    service_aggregation["top_ports"] = sorted(
        service_aggregation["service_statistics"].items(),
        key=lambda x: x[1]["count"],
        reverse=True
    )[:10]
    
    return service_aggregation

def aggregate_by_reputation(shodan_data, abuseipdb_data):
    """Aggregate data by reputation score"""
    reputation_aggregation = {
        "score_distribution": {
            "0-20": 0, "21-40": 0, "41-60": 0, "61-80": 0, "81-100": 0
        },
        "reputation_categories": {
            "malicious": 0, "suspicious": 0, "clean": 0, "unknown": 0
        },
        "high_confidence_threats": []
    }
    
    # Process Shodan enriched data
    for item in shodan_data:
        if "enrichment" in item:
            risk_score = item["enrichment"].get("risk_score", 0)
            reputation = item["enrichment"].get("reputation", "unknown")
            
            # Score distribution
            if risk_score <= 20:
                reputation_aggregation["score_distribution"]["0-20"] += 1
            elif risk_score <= 40:
                reputation_aggregation["score_distribution"]["21-40"] += 1
            elif risk_score <= 60:
                reputation_aggregation["score_distribution"]["41-60"] += 1
            elif risk_score <= 80:
                reputation_aggregation["score_distribution"]["61-80"] += 1
            else:
                reputation_aggregation["score_distribution"]["81-100"] += 1
            
            # Reputation categories
            reputation_aggregation["reputation_categories"][reputation] += 1
            
            # High confidence threats
            if risk_score > 80:
                reputation_aggregation["high_confidence_threats"].append({
                    "indicator": item.get("indicator", ""),
                    "source": "shodan",
                    "risk_score": risk_score,
                    "reputation": reputation,
                    "country": item["enrichment"].get("country", ""),
                    "categories": item["enrichment"].get("categories", [])
                })
        else:
            # Count as unknown if no enrichment
            reputation_aggregation["reputation_categories"]["unknown"] += 1
    
    # Process AbuseIPDB data
    for item in abuseipdb_data:
        abuse_score = item.get("raw_data", {}).get("abuse_confidence_score", 0)
        
        # Score distribution
        if abuse_score <= 20:
            reputation_aggregation["score_distribution"]["0-20"] += 1
        elif abuse_score <= 40:
            reputation_aggregation["score_distribution"]["21-40"] += 1
        elif abuse_score <= 60:
            reputation_aggregation["score_distribution"]["41-60"] += 1
        elif abuse_score <= 80:
            reputation_aggregation["score_distribution"]["61-80"] += 1
        else:
            reputation_aggregation["score_distribution"]["81-100"] += 1
        
        # Reputation categories
        if abuse_score > 80:
            reputation_aggregation["reputation_categories"]["malicious"] += 1
        elif abuse_score > 30:
            reputation_aggregation["reputation_categories"]["suspicious"] += 1
        else:
            reputation_aggregation["reputation_categories"]["clean"] += 1
        
        # High confidence threats
        if abuse_score > 80:
            reputation_aggregation["high_confidence_threats"].append({
                "indicator": item.get("indicator", ""),
                "source": "abuseipdb",
                "risk_score": abuse_score,
                "reputation": "malicious",
                "country": item.get("raw_data", {}).get("country_code", ""),
                "total_reports": item.get("raw_data", {}).get("total_reports", 0)
            })
    
    return reputation_aggregation

def combine_threat_indicators(shodan_data, abuseipdb_data):
    """Combine threat indicators from both sources"""
    combined_threats = {
        "unique_indicators": set(),
        "indicators_by_source": defaultdict(list),
        "cross_referenced_threats": [],
        "threat_categories": defaultdict(int)
    }
    
    # Collect all indicators
    all_indicators = {}
    
    # Shodan indicators
    for item in shodan_data:
        ip = item.get("indicator", "")
        if ip:
            all_indicators[ip] = {
                "sources": ["shodan"],
                "shodan_data": item,
                "abuseipdb_data": None
            }
            combined_threats["unique_indicators"].add(ip)
            combined_threats["indicators_by_source"]["shodan"].append(ip)
    
    # AbuseIPDB indicators
    for item in abuseipdb_data:
        ip = item.get("indicator", "")
        if ip:
            if ip in all_indicators:
                # IP exists in both sources - cross-referenced threat!
                all_indicators[ip]["sources"].append("abuseipdb")
                all_indicators[ip]["abuseipdb_data"] = item
                
                # Add to cross-referenced threats
                cross_ref_threat = {
                    "indicator": ip,
                    "sources": ["shodan", "abuseipdb"],
                    "shodan_risk": all_indicators[ip]["shodan_data"].get("enrichment", {}).get("risk_score", 0) if all_indicators[ip]["shodan_data"] else 0,
                    "abuseipdb_score": item.get("raw_data", {}).get("abuse_confidence_score", 0),
                    "country": all_indicators[ip]["shodan_data"].get("raw_data", {}).get("country", "unknown") if all_indicators[ip]["shodan_data"] else "unknown"
                }
                combined_threats["cross_referenced_threats"].append(cross_ref_threat)
                
                # Count threat categories
                abuse_score = item.get("raw_data", {}).get("abuse_confidence_score", 0)
                if abuse_score > 80:
                    combined_threats["threat_categories"]["high_confidence_cross_ref"] += 1
                else:
                    combined_threats["threat_categories"]["medium_confidence_cross_ref"] += 1
                    
            else:
                # New IP from AbuseIPDB
                all_indicators[ip] = {
                    "sources": ["abuseipdb"],
                    "shodan_data": None,
                    "abuseipdb_data": item
                }
                combined_threats["unique_indicators"].add(ip)
                combined_threats["indicators_by_source"]["abuseipdb"].append(ip)
    
    # Convert sets to lists for JSON serialization
    combined_threats["unique_indicators"] = list(combined_threats["unique_indicators"])
    combined_threats["indicators_by_source"] = dict(combined_threats["indicators_by_source"])
    combined_threats["threat_categories"] = dict(combined_threats["threat_categories"])
    
    # Add statistics
    combined_threats["statistics"] = {
        "total_unique_indicators": len(combined_threats["unique_indicators"]),
        "shodan_only_indicators": len([ip for ip in combined_threats["indicators_by_source"].get("shodan", []) if ip not in [x["indicator"] for x in combined_threats["cross_referenced_threats"]]]),
        "abuseipdb_only_indicators": len([ip for ip in combined_threats["indicators_by_source"].get("abuseipdb", []) if ip not in [x["indicator"] for x in combined_threats["cross_referenced_threats"]]]),
        "cross_referenced_indicators": len(combined_threats["cross_referenced_threats"])
    }
    
    return combined_threats

def aggregate_by_timeline(shodan_data, abuseipdb_data):
    """Aggregate data by timeline (recent activity)"""
    timeline_aggregation = {
        "recent_activity": [],
        "activity_by_hour": defaultdict(int),
        "sources_timeline": {
            "shodan": [],
            "abuseipdb": []
        }
    }
    
    # Process recent activity (last 24 hours simulation)
    current_time = datetime.datetime.now()
    
    # Shodan timeline
    for item in shodan_data:
        timestamp = item.get("timestamp", current_time.isoformat())
        timeline_aggregation["sources_timeline"]["shodan"].append({
            "indicator": item.get("indicator", ""),
            "timestamp": timestamp,
            "port": item.get("raw_data", {}).get("port", ""),
            "risk_score": item.get("enrichment", {}).get("risk_score", 0) if "enrichment" in item else 0
        })
    
    # AbuseIPDB timeline
    for item in abuseipdb_data:
        timestamp = item.get("timestamp", current_time.isoformat())
        timeline_aggregation["sources_timeline"]["abuseipdb"].append({
            "indicator": item.get("indicator", ""),
            "timestamp": timestamp,
            "abuse_score": item.get("raw_data", {}).get("abuse_confidence_score", 0),
            "reports": item.get("raw_data", {}).get("total_reports", 0)
        })
    
    # Sort by timestamp
    for source in timeline_aggregation["sources_timeline"]:
        timeline_aggregation["sources_timeline"][source].sort(
            key=lambda x: x["timestamp"], reverse=True
        )
    
    # Get recent activity (last 10 entries from each source)
    recent_shodan = timeline_aggregation["sources_timeline"]["shodan"][:10]
    recent_abuseipdb = timeline_aggregation["sources_timeline"]["abuseipdb"][:10]
    
    timeline_aggregation["recent_activity"] = recent_shodan + recent_abuseipdb
    
    return timeline_aggregation

def generate_summary_report(aggregations, date, out_dir):
    """Generate a summary report of all aggregations"""
    summary = {
        "generated_at": datetime.datetime.now().isoformat(),
        "date_analyzed": date,
        "overview": {
            "total_high_risk_indicators": aggregations["by_risk_level"].get("high_risk_count", 0),
            "total_medium_risk_indicators": aggregations["by_risk_level"].get("medium_risk_count", 0),
            "total_cross_referenced_threats": aggregations["combined_threats"]["statistics"]["cross_referenced_indicators"],
            "top_countries": aggregations["by_country"].get("top_countries_by_threats", [])[:5],
            "reputation_distribution": aggregations["by_reputation"].get("reputation_categories", {})
        },
        "key_findings": []
    }
    
    # Generate key findings
    high_risk_count = summary["overview"]["total_high_risk_indicators"]
    if high_risk_count > 0:
        summary["key_findings"].append(f"Found {high_risk_count} high-risk indicators requiring immediate attention")
    
    cross_ref_count = summary["overview"]["total_cross_referenced_threats"]
    if cross_ref_count > 0:
        summary["key_findings"].append(f"Identified {cross_ref_count} cross-referenced threats (present in both Shodan and AbuseIPDB)")
    
    top_countries = summary["overview"]["top_countries"]
    if top_countries:
        top_country = top_countries[0]
        summary["key_findings"].append(f"Most threats originate from {top_country[0]} ({top_country[1]['total_count']} indicators)")
    else:
        summary["key_findings"].append("No country data available for analysis")
    
    # Save summary
    summary_file = os.path.join(out_dir, f"{date}_summary_report.json")
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    
    print(f"✅ Saved summary report: {summary_file}")
    
    # Print quick summary to console
    print(f"\n📈 AGGREGATION SUMMARY:")
    print(f"   High-risk indicators: {summary['overview']['total_high_risk_indicators']}")
    print(f"   Medium-risk indicators: {summary['overview']['total_medium_risk_indicators']}")
    print(f"   Cross-referenced threats: {summary['overview']['total_cross_referenced_threats']}")
    
    if top_countries:
        print(f"   Top country: {top_countries[0][0]} ({top_countries[0][1]['total_count']} indicators)")
    else:
        print(f"   Top country: N/A")
    
    rep_dist = summary["overview"]["reputation_distribution"]
    print(f"   Reputation: Malicious({rep_dist.get('malicious', 0)}) "
          f"Suspicious({rep_dist.get('suspicious', 0)}) "
          f"Clean({rep_dist.get('clean', 0)}) "
          f"Unknown({rep_dist.get('unknown', 0)})")

if __name__ == "__main__":
    aggregate_data()