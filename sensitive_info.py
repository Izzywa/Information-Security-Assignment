# detect_sensitive_info.py
from scapy.all import rdpcap, TCP, IP
import re
from pathlib import Path

def detect_sensitive_info(pcap_file):
    sensitive_info_patterns = [
    # US-style SSN with optional dashes (adjust/remove for other countries)
    r'\d{3}-?\d{2}-?\d{4}',
    # Credit card candidate groups (capture groups of 13-19 digits with separators)
    r'((?:\d[ -]*?){13,19})',
    # token patterns and common API key labels (token, api_key, apikey, secret)
    r'(?i)(?:api[_-]?key|apikey|secret|token|auth)[\s:=/]+"?([A-Za-z0-9\-\._~\+/=]{8,256})"?',
    # JWT-like token (header.payload.signature)
    r'([A-Za-z0-9_-]+\.){2}[A-Za-z0-9_-]+',
    # UUID (common for identifiers/tokens)
    r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}',
    # URL-encoded password-like parameters (e.g., password=... & pwd=...)
    r'(?i)(?:password|pwd|pass)[\s]*=[\s]*([^&\s]{4,200})'
    ]
    
    found_info = []
    packets = rdpcap(pcap_file)
    
    for packet in packets:
        if packet.haslayer(TCP):
            try:
                payload = bytes(packet[TCP].payload).decode('utf-8', errors='ignore')
                for pattern in sensitive_info_patterns:
                    matches = re.findall(pattern, payload) # Execute the regular expressions and look for matches
                    if matches: # If found, store the result
                        found_info.append({
                            'src_ip': packet[IP].src,
                            'dst_ip': packet[IP].dst,
                            'matches': matches,
                            'payload': payload
                        })
            except:
                continue

    # Print results
    if len(found_info) == 0: 
        print(f"No sensitive information found in {filename}")
    for info in found_info:
        print(f"Source IP: {info['src_ip']}, Destination IP: {info['dst_ip']}")
        print(f"Sensitive Information: {info['matches']}")
        print(f"Payload: {info['payload']}")

    return found_info


BASE_DIR = Path(__file__).resolve().parent
filename = BASE_DIR / 'coursework.pcap'
detect_sensitive_info(str(filename))
