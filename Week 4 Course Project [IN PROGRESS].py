import requests
import json
from datetime import datetime

# --- Configuration ---
# NOTE: Replace 'YOUR_VIRUSTOTAL_API_KEY' with your actual API key.
# A free public API key will have certain rate limits and access restrictions.
VIRUSTOTAL_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

# Example URLs for demonstration:
# 1. A structured API (VirusTotal public IP report endpoint)
VT_IP_REPORT_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
# 2. A raw, unstructured threat feed (Replace with a real public feed URL if available)
RAW_FEED_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt" 
# 3. Another raw threat feed for additional IOCs
RAW_FEED_URL2 = "https://lists.blocklist.de/lists/all.txt" 
# Example IP to query (A known malicious IP for demonstration)
TEST_IP = "8.8.8.8" # NOTE: Using a non-malicious IP (Google DNS) for safer testing.
                    # Replace with a known bad IP for a real-world test (e.g., '1.1.1.1')


# --- Core Functions ---

def fetch_from_virustotal(ip_address: str) -> dict:
    """
    Fetches IP reputation data from the VirusTotal API.
    
    Args:
        ip_address: The IP address string to query.
        
    Returns:
        A dictionary containing the API response data, or an empty dictionary 
        on failure.
    """
    print(f"[*] Querying VirusTotal for IP: {ip_address}")
    
    # Check if the API key is set before proceeding
    if VIRUSTOTAL_API_KEY == "YOUR_VIRUSTOTAL_API_KEY":
        print("[!] WARNING: VirusTotal API Key is a placeholder. Skipping API call.")
        return {}

    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY
    }
    
    url = VT_IP_REPORT_URL.format(ip_address=ip_address)
    
    try:
        response = requests.get(url, headers=headers, timeout=15)
        response.raise_for_status() # Raise an HTTPError for bad responses (4xx or 5xx)
        return response.json()
        
    except requests.exceptions.HTTPError as errh:
        print(f"[!] HTTP Error: {errh}")
    except requests.exceptions.ConnectionError as errc:
        print(f"[!] Error Connecting: {errc}")
    except requests.exceptions.Timeout as errt:
        print(f"[!] Timeout Error: {errt}")
    except requests.exceptions.RequestException as err:
        print(f"[!] An unexpected error occurred: {err}")
        
    return {}

def fetch_raw_feed(url: str) -> list:
    """
    Fetches a raw text-based threat feed and processes the lines.
    
    Args:
        url: The URL of the raw text feed.
        
    Returns:
        A list of cleaned IOC strings (e.g., IPs, URLs) or an empty list.
    """
    print(f"\n[*] Fetching raw feed from: {url}")
    ioc_list = []
    
    try:
        response = requests.get(url, timeout=30)
        response.raise_for_status() # Raise an HTTPError for bad responses
        
        # Split the text content into lines
        lines = response.text.splitlines()
        
        # Filter out comments (lines starting with '#') and empty lines
        for line in lines:
            line = line.strip()
            if line and not line.startswith('#'):
                ioc_list.append(line)
                
    except requests.exceptions.RequestException as e:
        print(f"[!] Could not fetch raw feed: {e}")
        
    return ioc_list

def display_virustotal_report(data: dict, ip: str):
    """
    Parses and displays key information from the VirusTotal IP report.
    
    Args:
        data: The JSON response dictionary from the VirusTotal API.
        ip: The IP address that was queried.
    """
    if not data or 'data' not in data:
        print(f"[!] No valid data received for {ip}.")
        return

    attributes = data['data']['attributes']
    
    # Get the analysis summary
    analysis = attributes.get('last_analysis_stats', {})
    
    # Check for the presence of malicious flags
    malicious_count = analysis.get('malicious', 0)
    
    print("\n--- VirusTotal Report ---")
    print(f"  IP: {ip}")
    print(f"  Last Analysis Date: {datetime.fromtimestamp(attributes.get('last_analysis_date', 0))}")
    print(f"  Total Engines Analyzed: {analysis.get('total', 0)}")
    print(f"  **Malicious Detections: {malicious_count}**")
    print(f"  Harmless Detections: {analysis.get('harmless', 0)}")
    print(f"  Reputation Score: {attributes.get('reputation', 'N/A')}")
    
    if malicious_count > 0:
        print("  !!! ALERT: This IP has been flagged as malicious by security vendors.")
    print("---------------------------\n")

def save_vt_data_to_file(data: dict, filename: str):
    """
    Saves the VirusTotal data to a JSON file.
    
    Args:
        data: The dictionary data to save.
        filename: The name of the file to save to.
    """
    print(f"[*] Saving VirusTotal data to file: {filename}")
    try:
        with open(filename, 'w') as f:
            json.dump(data, f, indent=4)
        print(f"[+] Data successfully saved to {filename}")
    except Exception as e:
        print(f"[!] Error saving data to file: {e}")
    print()


def display_raw_feed_ioc(ioc_list: list, url: str):
    """
    Displays the summary of the raw threat feed.
    
    Args:
        ioc_list: The list of IOCs gathered from the feed.
        url: The source URL of the feed.
    """
    
    print("--- Raw Threat Feed Summary ---")
    print(f"  Source: {url}")
    
    if not ioc_list:
        print("  [!] No IOCs found in the feed.")
        return
        
    print(f"  Total IOCs Gathered: {len(ioc_list)}")
    # Displaying the first 5 IOCs for a quick preview
    print("  First 5 IOCs:")
    for ioc in ioc_list[:5]:
        print(f"    - {ioc}")
    
    print("  (Remaining IOCs are stored in the 'ioc_list' variable for further processing.)")
    print("---------------------------------\n")


def save_iocs_to_file(ioc_list: list, filename: str = "gathered_iocs.txt"):
    """
    Saves the list of IOCs to a text file.
    
    Args:
        ioc_list: The list of IOCs to save.
        filename: The name of the file to save to (default: 'gathered_iocs.txt').
    """
    print(f"[*] Saving {len(ioc_list)} IOCs to file: {filename}")
    try:
        with open(filename, 'w') as f:
            for ioc in ioc_list:
                f.write(ioc + '\n')
        print(f"[+] IOCs successfully saved to {filename}")
    except Exception as e:
        print(f"[!] Error saving IOCs to file: {e}")
    print()


def main():
    """
    Main function to execute the threat intelligence gathering process.
    """
    print("=============================================")
    print("  Threat Intelligence Gatherer Tool Started")
    print(f"  Current Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=============================================")
    
    # 1. Structured API Fetch (VirusTotal)
    print("\n[SECTION 1: STRUCTURED API FETCH]")
    vt_data = fetch_from_virustotal(TEST_IP)
    display_virustotal_report(vt_data, TEST_IP)
    save_vt_data_to_file(vt_data, f"vt_report_{TEST_IP.replace('.', '_')}.json")
    
    # 2. Unstructured Raw Feed Fetch
    print("\n[SECTION 2: RAW FEED FETCH]")
    raw_iocs = fetch_raw_feed(RAW_FEED_URL)
    display_raw_feed_ioc(raw_iocs, RAW_FEED_URL)
    save_iocs_to_file(raw_iocs)
    
    # 3. Additional Raw Feed Fetch
    print("\n[SECTION 3: ADDITIONAL RAW FEED FETCH]")
    raw_iocs2 = fetch_raw_feed(RAW_FEED_URL2)
    display_raw_feed_ioc(raw_iocs2, RAW_FEED_URL2)
    save_iocs_to_file(raw_iocs2, "gathered_iocs2.txt")
    
    print("=============================================")
    print("  Threat Intelligence Gathering Complete")
    print("=============================================")

# Standard Python entry point
if __name__ == "__main__":
    main()