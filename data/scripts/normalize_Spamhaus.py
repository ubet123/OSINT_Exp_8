# scripts/normalize_spamhaus.py
import datetime
import os
import sys
import json
import ipaddress

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import read_jsonl, write_jsonl, ensure_dir

def normalize_spamhaus():
    DATE = datetime.date.today().isoformat()
    
    # Input files
    drop_file = f"data/raw/spamhaus/{DATE}_drop.jsonl"
    edrop_file = f"data/raw/spamhaus/{DATE}_edrop.jsonl"
    dropv6_file = f"data/raw/spamhaus/{DATE}_dropv6.jsonl"
    statistics_file = f"data/raw/spamhaus/{DATE}_statistics.jsonl"
    checked_ips_file = f"data/raw/spamhaus/{DATE}_checked_ips.jsonl"
    
    # Output file
    out_dir = f"data/processed/spamhaus"
    ensure_dir(out_dir)
    out_file = os.path.join(out_dir, f"{DATE}.jsonl")
    
    normalized_data = []
    
    # Normalize DROP/EDROP data
    blocklist_files = [
        (drop_file, "drop"),
        (edrop_file, "edrop"), 
        (dropv6_file, "dropv6")
    ]
    
    for file_path, list_type in blocklist_files:
        if os.path.exists(file_path):
            list_data = read_jsonl(file_path)
            for item in list_data:
                normalized = {
                    "indicator": item.get("cidr_block", ""),
                    "type": f"spamhaus_{list_type}",
                    "timestamp": datetime.datetime.now().isoformat(),
                    "source": "spamhaus",
                    "raw_data": {
                        "cidr_block": item.get("cidr_block", ""),
                        "list_type": item.get("list_type", ""),
                        "description": item.get("description", ""),
                        "ip_version": get_ip_version(item.get("cidr_block", "")),
                        "source_url": item.get("source_url", "")
                    },
                    "provenance": {
                        "source": f"spamhaus_{list_type}",
                        "collection_time": item.get("_collected_at", "")
                    }
                }
                
                # Add network information
                try:
                    network = ipaddress.ip_network(item.get("cidr_block", ""), strict=False)
                    normalized["raw_data"]["network_size"] = network.num_addresses
                    normalized["raw_data"]["is_private"] = network.is_private
                    normalized["raw_data"]["is_global"] = network.is_global
                except ValueError:
                    normalized["raw_data"]["network_size"] = 0
                    normalized["raw_data"]["is_private"] = False
                    normalized["raw_data"]["is_global"] = False
                
                normalized_data.append(normalized)
    
    # Normalize statistics data
    if os.path.exists(statistics_file):
        stats_data = read_jsonl(statistics_file)
        for item in stats_data:
            normalized = {
                "indicator": "spamhaus_statistics",
                "type": "statistics",
                "timestamp": datetime.datetime.now().isoformat(),
                "source": "spamhaus",
                "raw_data": {
                    "total_entries": item.get("total_entries", 0),
                    "by_list_type": item.get("by_list_type", {}),
                    "ipv4_networks": item.get("ipv4_networks", 0),
                    "ipv6_networks": item.get("ipv6_networks", 0),
                    "collection_date": item.get("collection_date", "")
                },
                "provenance": {
                    "source": "spamhaus_statistics",
                    "collection_time": item.get("_collected_at", "")
                }
            }
            normalized_data.append(normalized)
    
    # Normalize checked IPs data
    if os.path.exists(checked_ips_file):
        checked_data = read_jsonl(checked_ips_file)
        for item in checked_data:
            normalized = {
                "indicator": item.get("checked_ip", ""),
                "type": "ip_check_result",
                "timestamp": datetime.datetime.now().isoformat(),
                "source": "spamhaus",
                "raw_data": {
                    "checked_ip": item.get("checked_ip", ""),
                    "ip_version": item.get("ip_version", ""),
                    "found_in_lists": item.get("found_in_lists", False),
                    "matched_entries_count": len(item.get("matched_entries", [])),
                    "lists_checked": item.get("lists_checked", [])
                },
                "provenance": {
                    "source": "spamhaus_check",
                    "collection_time": item.get("_collected_at", "")
                }
            }
            
            # Add sample matched entries
            matched_entries = item.get("matched_entries", [])
            if matched_entries:
                normalized["raw_data"]["matched_entries_sample"] = [
                    {"cidr": e.get("cidr_block", ""), "list_type": e.get("list_type", "")}
                    for e in matched_entries[:3]  # Limit to 3 entries
                ]
            
            normalized_data.append(normalized)
    
    # Save normalized data
    if normalized_data:
        write_jsonl(out_file, normalized_data)
        print(f"✅ Normalized {len(normalized_data)} Spamhaus records to: {out_file}")
        
        # Print sample
        print("📋 Sample normalized Spamhaus record:")
        print(json.dumps(normalized_data[0], indent=2))
    else:
        print("❌ No Spamhaus data found to normalize")

def get_ip_version(cidr_block):
    """Get IP version from CIDR block"""
    try:
        network = ipaddress.ip_network(cidr_block, strict=False)
        return network.version
    except ValueError:
        return 0

if __name__ == "__main__":
    normalize_spamhaus()