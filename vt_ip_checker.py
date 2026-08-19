import os
import sys
import requests
import urllib3
from colorama import init, Fore, Style
from tqdm import tqdm
import time
from dotenv import load_dotenv

init(autoreset=True)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

load_dotenv()

def check_ips(ip_list, api_key):
    results = []
    
    for ip in tqdm(ip_list, desc="Analyzing IPs", unit="IP"):
        url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip.strip()}'
        headers = {
            'accept': 'application/json',
            'x-apikey': api_key
        }
        
        try:
            response = requests.get(url, headers=headers, verify=False)
            response.raise_for_status()
            
            data = response.json()['data']['attributes']
            results.append({
                'ip': ip.strip(),
                'as_owner': data.get('as_owner', 'N/A'),
                'country': data.get('country', 'N/A'),
                'last_analysis_stats': data.get('last_analysis_stats', {}),
                'reputation': data.get('reputation', 0),
                'total_votes': {
                    'harmless': data.get('total_votes', {}).get('harmless', 0),
                    'malicious': data.get('total_votes', {}).get('malicious', 0)
                }
            })
            
            # VirusTotal has a rate limit of 4 requests per minute for the free API
            time.sleep(15.1)
            
        except requests.RequestException as e:
            results.append({
                'ip': ip.strip(),
                'error': f'Failed to fetch data: {str(e)}'
            })
    
    return results

def assess_ip_risk(result):
    if 'error' in result:
        return False, []
    
    risk_factors = []
    
    reputation = result['reputation']
    if reputation < 0:
        risk_factors.append(f"Bad reputation score: {reputation}")
        
    stats = result['last_analysis_stats']
    malicious = stats.get('malicious', 0)
    suspicious = stats.get('suspicious', 0)
    
    if malicious > 0:
        risk_factors.append(f"{malicious} security vendors flagged as malicious")
    if suspicious > 0:
        risk_factors.append(f"{suspicious} security vendors flagged as suspicious")
        
    votes = result['total_votes']
    if votes['malicious'] > votes['harmless']:
        risk_factors.append(f"Negative community rating ({votes['malicious']} malicious votes)")
    
    return len(risk_factors) > 0, risk_factors

def print_results(results):
    for i, result in enumerate(results):
        is_malicious, risk_factors = assess_ip_risk(result)
        ip_color = Fore.RED if is_malicious else Fore.GREEN
        
        print(f"{Fore.BLUE}IP: {ip_color}{result['ip']}")
        if 'error' in result:
            print(f"{Fore.RED}  Error: {result['error']}")
        else:
            print(f"{Fore.YELLOW}  AS Owner: {Fore.WHITE}{result['as_owner']}")
            print(f"{Fore.YELLOW}  Country: {Fore.WHITE}{result['country']}")
            
            reputation = result['reputation']
            rep_color = Fore.GREEN if reputation >= 0 else Fore.RED
            print(f"{Fore.YELLOW}  Reputation: {rep_color}{reputation}")
            
            stats = result['last_analysis_stats']
            print(f"{Fore.YELLOW}  Analysis Results:")
            print(f"{Fore.GREEN}    Clean: {stats.get('harmless', 0)}")
            print(f"{Fore.RED}    Malicious: {stats.get('malicious', 0)}")
            print(f"{Fore.YELLOW}    Suspicious: {stats.get('suspicious', 0)}")
            print(f"{Fore.WHITE}    Undetected: {stats.get('undetected', 0)}")
            
            votes = result['total_votes']
            print(f"{Fore.YELLOW}  Community Votes:")
            print(f"{Fore.GREEN}    Harmless: {votes['harmless']}")
            print(f"{Fore.RED}    Malicious: {votes['malicious']}")
            
            if risk_factors:
                print(f"{Fore.RED}  Risk Factors:")
                for factor in risk_factors:
                    print(f"{Fore.RED}    • {factor}")
            else:
                print(f"{Fore.GREEN}  No risk factors detected")
        
        if i < len(results) - 1:
            print(f"{Fore.BLUE}{'-'*50}")

def main():
    if len(sys.argv) < 2:
        print(f"{Fore.RED}Usage: python vt_ip_checker.py <file_with_ips>")
        sys.exit(1)

    # Securely fetch API key
    api_key = os.getenv('VIRUSTOTAL_API_KEY')
    if not api_key:
        print(f"{Fore.RED}Error: VIRUSTOTAL_API_KEY not found in environment variables. Please check your .env file.")
        sys.exit(1)
    
    with open(sys.argv[1], 'r') as file:
        ip_list = file.readlines()

    ip_list = list(dict.fromkeys(ip.strip() for ip in ip_list if ip.strip()))
    results = check_ips(ip_list, api_key)
    print_results(results)

if __name__ == "__main__":
    main()