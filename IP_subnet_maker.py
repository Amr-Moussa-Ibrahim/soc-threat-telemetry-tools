import ipaddress
import csv
import requests
from collections import defaultdict

def download_major_tech_ips():
    """
    Function to download IP ranges for major tech companies.
    In a real implementation, you would use official sources for each company.
    This is a simplified example that uses public IP range APIs.
    """
    tech_companies_ips = set()
    
    # AWS IP ranges
    try:
        aws_response = requests.get('https://ip-ranges.amazonaws.com/ip-ranges.json', timeout=10)
        if aws_response.status_code == 200:
            aws_data = aws_response.json()
            for prefix in aws_data.get('prefixes', []):
                if 'ip_prefix' in prefix:
                    tech_companies_ips.add(prefix['ip_prefix'])
    except Exception as e:
        print(f"Warning: Could not fetch AWS IP ranges: {e}")
    
    # For Google, Apple, and other companies, you would need to use their official IP range lists
    # This is simplified for the example
    major_tech_prefixes = [
        '8.8.8.0/24',      # Google DNS
        '8.8.4.0/24',      # Google DNS
        '172.217.0.0/16',  # Google
        '17.0.0.0/8',      # Apple
        '17.128.0.0/9',    # Apple
        '17.192.0.0/10',   # Apple
    ]
    
    for prefix in major_tech_prefixes:
        tech_companies_ips.add(prefix)
    
    return tech_companies_ips

def is_ip_in_tech_ranges(ip, tech_networks):
    """Check if an IP is in the tech company networks"""
    ip_obj = ipaddress.ip_address(ip)
    for network_str in tech_networks:
        network = ipaddress.ip_network(network_str, strict=False)
        if ip_obj in network:
            return True
    return False

def consolidate_ips_to_subnets(ip_list, tech_networks, max_subnets=None):
    """
    Consolidate IPs into subnets while excluding tech company IPs.
    Uses a hierarchical approach to group IPs by their network bits.
    """
    # Remove tech company IPs
    filtered_ips = [ip for ip in ip_list if not is_ip_in_tech_ranges(ip, tech_networks)]
    print(f"Filtered out {len(ip_list) - len(filtered_ips)} tech company IPs")
    
    # Sort IPs for more efficient processing
    ip_objects = sorted([ipaddress.ip_address(ip) for ip in filtered_ips])
    
    # Try different subnet sizes until we get close to desired number of subnets
    for prefix_len in range(32, 7, -1):  # From /32 (individual IPs) down to /8 (large subnets)
        subnet_dict = defaultdict(list)
        
        # Group IPs by potential subnet
        for ip in ip_objects:
            # Create a subnet of the current prefix length that would contain this IP
            subnet = ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False)
            subnet_dict[subnet].append(ip)
        
        # If we've reached our target number of subnets, stop
        if max_subnets and len(subnet_dict) <= max_subnets:
            break
    
    # Convert back to string representation
    subnets = list(subnet_dict.keys())
    
    # Further optimization: Try to merge adjacent subnets if possible
    if max_subnets and len(subnets) > max_subnets:
        subnets = sorted(subnets)
        merged_subnets = []
        i = 0
        while i < len(subnets):
            current = subnets[i]
            # Try to find supernet that includes current subnet
            for j in range(current.prefixlen - 1, 0, -1):
                try:
                    supernet = ipaddress.ip_network(f"{current.network_address}/{j}", strict=False)
                    # Check if supernet contains any tech company IPs
                    contains_tech_ip = False
                    for tech_net in tech_networks:
                        if (ipaddress.ip_network(tech_net).subnet_of(supernet) or 
                            ipaddress.ip_network(tech_net).supernet_of(supernet)):
                            contains_tech_ip = True
                            break
                    
                    # Check if all IPs in the supernet are in our original set or are tech IPs
                    if not contains_tech_ip:
                        merged_subnets.append(supernet)
                        # Skip all subnets contained in this supernet
                        while i < len(subnets) and subnets[i].subnet_of(supernet):
                            i += 1
                        break
                except ValueError:
                    pass
            else:
                merged_subnets.append(current)
                i += 1
        
        subnets = merged_subnets
    
    return [str(subnet) for subnet in subnets]

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Consolidate IP addresses into subnets excluding tech company IPs')
    parser.add_argument('input_file', help='Input file with list of IPs (one per line)')
    parser.add_argument('output_file', help='Output file for subnet list')
    parser.add_argument('--max-subnets', type=int, default=None, 
                        help='Target maximum number of subnets (optional)')
    
    args = parser.parse_args()
    
    # Read IP addresses from file
    with open(args.input_file, 'r') as f:
        ip_list = [line.strip() for line in f if line.strip()]
    
    print(f"Read {len(ip_list)} IP addresses")
    
    # Download tech company IP ranges
    tech_networks = download_major_tech_ips()
    print(f"Downloaded {len(tech_networks)} tech company network ranges")
    
    # Consolidate IPs into subnets
    subnets = consolidate_ips_to_subnets(ip_list, tech_networks, args.max_subnets)
    
    # Write subnets to output file
    with open(args.output_file, 'w') as f:
        for subnet in subnets:
            f.write(f"{subnet}\n")
    
    print(f"Consolidated {len(ip_list)} IPs into {len(subnets)} subnets")
    print(f"Results written to {args.output_file}")

if __name__ == "__main__":
    main()