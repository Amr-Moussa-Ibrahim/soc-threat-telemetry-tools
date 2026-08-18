import os
import sys
import requests
import urllib3
from colorama import init, Fore
from tqdm import tqdm
from dotenv import load_dotenv

init(autoreset=True)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

load_dotenv()

def check_ips(ip_list, api_key):
    results = []
    
    for ip in tqdm(ip_list, desc="Analyzing IPs", unit="IP"):
        url = 'https://api.abuseipdb.com/api/v2/check'
        querystring = {
            'ipAddress': ip.strip(),
            'maxAgeInDays': '365'
        }
        headers = {
            'Accept': 'application/json',
            'Key': api_key
        }
        
        try:
            response = requests.get(url, headers=headers, params=querystring, verify=False)
            response.raise_for_status()
            
            data = response.json()['data']
            results.append({
                'ip': ip.strip(),
                'isp': data.get('isp', 'N/A'),
                'hostnames': data.get('hostnames', ['N/A']),
                'domain': data.get('domain', 'N/A'),
                'country': data.get('countryCode', 'N/A'),
                'abuseConfidenceScore': data.get('abuseConfidenceScore', 0),
                'totalReports': data.get('totalReports', 0)
            })
        except requests.RequestException as e:
            results.append({
                'ip': ip.strip(),
                'error': f'Failed to fetch data: {str(e)}'
            })
    
    return results

def print_results(results):
    for i, result in enumerate(results):
        is_abusive = result.get('abuseConfidenceScore', 0) > 0
        ip_color = Fore.RED if is_abusive else Fore.GREEN
        
        print(f"{Fore.BLUE}IP: {ip_color}{result['ip']}")
        if 'error' in result:
            print(f"{Fore.RED}  Error: {result['error']}")
        else:
            print(f"{Fore.YELLOW}  ISP: {Fore.WHITE}{result['isp']}")
            print(f"{Fore.YELLOW}  Hostname(s): {Fore.WHITE}{', '.join(result['hostnames'])}")
            print(f"{Fore.YELLOW}  Domain Name: {Fore.WHITE}{result['domain']}")
            print(f"{Fore.YELLOW}  Country: {Fore.WHITE}{result['country']}")
            
            confidence_color = Fore.RED if result['abuseConfidenceScore'] > 10 else Fore.GREEN
            reports_color = Fore.RED if result['totalReports'] > 0 else Fore.GREEN
            
            print(f"{Fore.YELLOW}  Abuse Confidence: {confidence_color}{result['abuseConfidenceScore']}%")
            print(f"{Fore.YELLOW}  Total Reports: {reports_color}{result['totalReports']}")
        
        if i < len(results) - 1:
            print(f"{Fore.BLUE}{'-'*50}")

def main():
    if len(sys.argv) < 2:
        print(f"{Fore.RED}Usage: python abuseipdb_checker.py <file_with_ips>")
        sys.exit(1)

    # Fetch API key securely from environment
    api_key = os.getenv('ABUSEIPDB_API_KEY')
    if not api_key:
        print(f"{Fore.RED}Error: ABUSEIPDB_API_KEY not found in environment variables. Please check your .env file.")
        sys.exit(1)
    
    with open(sys.argv[1], 'r') as file:
        ip_list = file.readlines()

    ip_list = list(dict.fromkeys(ip.strip() for ip in ip_list if ip.strip()))
    results = check_ips(ip_list, api_key)
    print_results(results)

if __name__ == "__main__":
    main()