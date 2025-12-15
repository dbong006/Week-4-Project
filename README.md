# Threat Intelligence Gatherer Tool

A Python script for gathering threat intelligence data from various sources, including structured APIs and raw threat feeds.

## Description

This tool automates the collection of Indicators of Compromise (IOCs) such as malicious IP addresses from public threat intelligence feeds. It queries the VirusTotal API for specific IPs and fetches raw data from open-source blocklists.

## Features

- **Structured API Fetch**: Queries VirusTotal for threat data on a specified IP address.
- **Raw Feed Fetch**: Downloads and parses raw threat feeds from public sources.
- **Data Export**: Saves gathered data to JSON and text files for further analysis.

## Requirements

- Python 3.8 or higher
- `requests` library

## Installation

1. Ensure Python 3.8+ is installed.
2. Install the required library:
   ```
   pip install requests
   ```
3. Download or clone this script to your local machine.

## Configuration

- **VirusTotal API Key**: The script includes a placeholder API key (`YOUR_VIRUSTOTAL_API_KEY`). Replace it with a valid VirusTotal API key for actual queries. Sign up at [VirusTotal](https://www.virustotal.com/) to obtain one.
- **Target IP**: Currently set to `8.8.8.8` (Google DNS). Modify the `target_ip` variable to query a different IP.
- **Feed URLs**: The script fetches from predefined URLs. You can add or modify the `feed_urls` list for additional sources.

## Usage

Run the script from the command line:

```
python "Week 4 Course Project [IN PROGRESS].py"
```

The script will:
1. Attempt to query VirusTotal for the target IP.
2. Fetch and parse raw threat feeds.
3. Save data to output files in the same directory.

## Output Files

- `vt_report_<IP>.json`: JSON report from VirusTotal (if API key is valid).
- `gathered_iocs.txt`: IOCs from the first feed.
- `gathered_iocs2.txt`: IOCs from the second feed.

## Notes

- If the VirusTotal API key is invalid or missing, the script will skip the API call and note it in the output.
- The script includes basic error handling for network requests.
- Ensure you comply with the terms of service for any APIs or feeds used.

## Troubleshooting

- **Import Errors**: Ensure `requests` is installed (`pip install requests`).
- **API Errors**: Verify your VirusTotal API key and internet connection.
- **File Permissions**: Make sure the script has write permissions in the current directory.

## License

This project is for educational purposes. Use responsibly and in accordance with applicable laws and terms of service.