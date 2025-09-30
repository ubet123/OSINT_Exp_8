# scripts/collect_spamhaus.py
import datetime
import requests
import os
import json
import sys
import ipaddress

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils import env, ensure_dir

def fetch_spamhaus_drop():
    """Fetch Spamhaus DROP (Don't Route Or Peer) list - completely free"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/spamhaus"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_drop.jsonl")
    
    print("🔍 Fetching Spamhaus DROP list...")
    
    # Spamhaus DROP list URL
    url = "https://www.spamhaus.org/drop/drop.txt"
    
    try:
        response = requests.get(url, timeout=30)
        
        if response.status_code == 200:
            lines = response.text.split('\n')
            
            all_results = []
            for line in lines:
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith(';') or line.startswith('#'):
                    continue
                
                # Parse CIDR blocks (e.g., "1.0.0.0/8 ; SBL - example")
                parts = line.split(';')
                if len(parts) >= 1:
                    cidr_block = parts[0].strip()
                    
                    # Validate CIDR format
                    try:
                        ipaddress.ip_network(cidr_block, strict=False)
                        
                        result = {
                            "cidr_block": cidr_block,
                            "list_type": "DROP",
                            "description": parts[1].strip() if len(parts) > 1 else "Spamhaus DROP list",
                            "source_url": url,
                            "source": "spamhaus_drop",
                            "_collected_at": datetime.datetime.now().isoformat()
                        }
                        all_results.append(result)
                        
                    except ValueError:
                        # Skip invalid CIDR blocks
                        continue
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} Spamhaus DROP entries to: {OUT_FILE}")
            
            # Show sample
            if all_results:
                print("📋 Sample DROP entry:")
                sample = all_results[0]
                print(f"   CIDR: {sample['cidr_block']}")
                print(f"   Type: {sample['list_type']}")
                print(f"   Description: {sample['description']}")
            
            return True
            
        else:
            print(f"❌ Spamhaus DROP fetch error: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching Spamhaus DROP: {e}")
        return False

def fetch_spamhaus_edrop():
    """Fetch Spamhaus EDROP (Extended DROP) list - completely free"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/spamhaus"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_edrop.jsonl")
    
    print("🔍 Fetching Spamhaus EDROP list...")
    
    # Spamhaus EDROP list URL
    url = "https://www.spamhaus.org/drop/edrop.txt"
    
    try:
        response = requests.get(url, timeout=30)
        
        if response.status_code == 200:
            lines = response.text.split('\n')
            
            all_results = []
            for line in lines:
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith(';') or line.startswith('#'):
                    continue
                
                # Parse CIDR blocks (e.g., "1.0.0.0/8 ; SBL - example")
                parts = line.split(';')
                if len(parts) >= 1:
                    cidr_block = parts[0].strip()
                    
                    # Validate CIDR format
                    try:
                        ipaddress.ip_network(cidr_block, strict=False)
                        
                        result = {
                            "cidr_block": cidr_block,
                            "list_type": "EDROP",
                            "description": parts[1].strip() if len(parts) > 1 else "Spamhaus EDROP list",
                            "source_url": url,
                            "source": "spamhaus_edrop",
                            "_collected_at": datetime.datetime.now().isoformat()
                        }
                        all_results.append(result)
                        
                    except ValueError:
                        # Skip invalid CIDR blocks
                        continue
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} Spamhaus EDROP entries to: {OUT_FILE}")
            
            # Show sample
            if all_results:
                print("📋 Sample EDROP entry:")
                sample = all_results[0]
                print(f"   CIDR: {sample['cidr_block']}")
                print(f"   Type: {sample['list_type']}")
                print(f"   Description: {sample['description']}")
            
            return True
            
        else:
            print(f"❌ Spamhaus EDROP fetch error: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching Spamhaus EDROP: {e}")
        return False

def fetch_spamhaus_dropv6():
    """Fetch Spamhaus IPv6 DROP list - completely free"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/spamhaus"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_dropv6.jsonl")
    
    print("🔍 Fetching Spamhaus IPv6 DROP list...")
    
    # Spamhaus IPv6 DROP list URL
    url = "https://www.spamhaus.org/drop/dropv6.txt"
    
    try:
        response = requests.get(url, timeout=30)
        
        if response.status_code == 200:
            lines = response.text.split('\n')
            
            all_results = []
            for line in lines:
                line = line.strip()
                
                # Skip comments and empty lines
                if not line or line.startswith(';') or line.startswith('#'):
                    continue
                
                # Parse IPv6 CIDR blocks
                parts = line.split(';')
                if len(parts) >= 1:
                    cidr_block = parts[0].strip()
                    
                    # Validate CIDR format
                    try:
                        ipaddress.ip_network(cidr_block, strict=False)
                        
                        result = {
                            "cidr_block": cidr_block,
                            "list_type": "DROPv6",
                            "description": parts[1].strip() if len(parts) > 1 else "Spamhaus IPv6 DROP list",
                            "ip_version": 6,
                            "source_url": url,
                            "source": "spamhaus_dropv6",
                            "_collected_at": datetime.datetime.now().isoformat()
                        }
                        all_results.append(result)
                        
                    except ValueError:
                        # Skip invalid CIDR blocks
                        continue
            
            # Save results
            with open(OUT_FILE, "w", encoding="utf-8") as f:
                for obj in all_results:
                    f.write(json.dumps(obj, ensure_ascii=False) + "\n")
            
            print(f"✅ Saved {len(all_results)} Spamhaus IPv6 DROP entries to: {OUT_FILE}")
            return True
            
        else:
            print(f"❌ Spamhaus DROPv6 fetch error: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"❌ Error fetching Spamhaus DROPv6: {e}")
        return False

def check_ip_spamhaus(ip_address):
    """Check if an IP address is in Spamhaus DROP/EDROP lists"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/spamhaus"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_checked_ips.jsonl")
    
    print(f"🔍 Checking IP in Spamhaus: {ip_address}")
    
    try:
        # Validate IP address
        ip = ipaddress.ip_address(ip_address)
        
        # Load all DROP/EDROP lists
        drop_file = f"data/raw/spamhaus/{DATE}_drop.jsonl"
        edrop_file = f"data/raw/spamhaus/{DATE}_edrop.jsonl"
        dropv6_file = f"data/raw/spamhaus/{DATE}_dropv6.jsonl"
        
        matched_entries = []
        
        # Check DROP list
        if os.path.exists(drop_file):
            with open(drop_file, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        entry = json.loads(line)
                        network = ipaddress.ip_network(entry['cidr_block'], strict=False)
                        if ip in network:
                            matched_entries.append(entry)
        
        # Check EDROP list
        if os.path.exists(edrop_file):
            with open(edrop_file, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        entry = json.loads(line)
                        network = ipaddress.ip_network(entry['cidr_block'], strict=False)
                        if ip in network:
                            matched_entries.append(entry)
        
        # Check DROPv6 list (for IPv6 addresses)
        if ip.version == 6 and os.path.exists(dropv6_file):
            with open(dropv6_file, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        entry = json.loads(line)
                        network = ipaddress.ip_network(entry['cidr_block'], strict=False)
                        if ip in network:
                            matched_entries.append(entry)
        
        # Create result
        result = {
            "checked_ip": ip_address,
            "ip_version": ip.version,
            "found_in_lists": len(matched_entries) > 0,
            "matched_entries": matched_entries,
            "lists_checked": ["DROP", "EDROP", "DROPv6"],
            "source": "spamhaus_check",
            "_collected_at": datetime.datetime.now().isoformat()
        }
        
        # Save result
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            f.write(json.dumps(result, ensure_ascii=False) + "\n")
        
        if matched_entries:
            print(f"✅ IP found in {len(matched_entries)} Spamhaus list(s)")
            for entry in matched_entries:
                print(f"   - {entry['list_type']}: {entry['cidr_block']}")
        else:
            print(f"✅ IP not found in Spamhaus DROP/EDROP lists")
        
        return True
        
    except ValueError as e:
        print(f"❌ Invalid IP address: {e}")
        return False
    except Exception as e:
        print(f"❌ Error checking IP in Spamhaus: {e}")
        return False

def generate_spamhaus_statistics():
    """Generate statistics from collected Spamhaus data"""
    DATE = datetime.date.today().isoformat()
    OUT_DIR = f"data/raw/spamhaus"
    ensure_dir(OUT_DIR)
    OUT_FILE = os.path.join(OUT_DIR, f"{DATE}_statistics.jsonl")
    
    print("🔍 Generating Spamhaus statistics...")
    
    try:
        # Load all lists
        lists_data = {
            "DROP": f"data/raw/spamhaus/{DATE}_drop.jsonl",
            "EDROP": f"data/raw/spamhaus/{DATE}_edrop.jsonl", 
            "DROPv6": f"data/raw/spamhaus/{DATE}_dropv6.jsonl"
        }
        
        stats = {
            "total_entries": 0,
            "by_list_type": {},
            "ipv4_networks": 0,
            "ipv6_networks": 0,
            "collection_date": DATE,
            "source": "spamhaus_statistics",
            "_collected_at": datetime.datetime.now().isoformat()
        }
        
        for list_type, file_path in lists_data.items():
            if os.path.exists(file_path):
                with open(file_path, 'r', encoding='utf-8') as f:
                    entries = [json.loads(line) for line in f if line.strip()]
                
                stats["by_list_type"][list_type] = len(entries)
                stats["total_entries"] += len(entries)
                
                # Count IP versions
                for entry in entries:
                    try:
                        network = ipaddress.ip_network(entry['cidr_block'], strict=False)
                        if network.version == 4:
                            stats["ipv4_networks"] += 1
                        else:
                            stats["ipv6_networks"] += 1
                    except ValueError:
                        continue
        
        # Save statistics
        with open(OUT_FILE, "w", encoding="utf-8") as f:
            f.write(json.dumps(stats, ensure_ascii=False) + "\n")
        
        print(f"✅ Saved Spamhaus statistics to: {OUT_FILE}")
        print(f"📊 Statistics:")
        print(f"   Total CIDR blocks: {stats['total_entries']}")
        for list_type, count in stats['by_list_type'].items():
            print(f"   {list_type}: {count} blocks")
        print(f"   IPv4 networks: {stats['ipv4_networks']}")
        print(f"   IPv6 networks: {stats['ipv6_networks']}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error generating Spamhaus statistics: {e}")
        return False

if __name__ == "__main__":
    fetch_spamhaus_drop()
    fetch_spamhaus_edrop()
    fetch_spamhaus_dropv6()
    generate_spamhaus_statistics()
    
    # Example IP checks (you can modify these)
    example_ips = [
        "192.168.1.1",  # Private IP for testing
        "8.8.8.8",      # Google DNS
        "1.1.1.1"       # Cloudflare DNS
    ]
    
    for ip in example_ips:
        check_ip_spamhaus(ip)