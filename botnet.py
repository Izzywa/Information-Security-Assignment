# detect_botnet.py
from scapy.all import IP, TCP, rdpcap
from collections import defaultdict

'''
Botnet detection focuses on identifying suspicious activity that stems from multiple devices, which can be detected by:
Tracking the same behavior from multiple IP addresses to multiple ports.
Noting synchronised patterns (such as the same timestamp across packets).

1. Clustering IPs: Identify IPs behaving in a coordinated manner (same actions at the same time).
2. Detect Botnet: If many IPs are involved in the same behavior, flag it as potential botnet activity.
'''

def detect_botnet(packets):
    ip_traffic = defaultdict(list)
    
    found = 0 # Count how many botnets are found, report it to the user at the end

    for pkt in packets:
        if IP in pkt and TCP in pkt:
            ip_traffic[pkt[IP].src].append((pkt[TCP].dport, pkt.time))

    for ip, traffic in ip_traffic.items():
        # Check for coordinated traffic patterns (e.g., same dport over a short time span)
        traffic_times = [t for _, t in traffic]
        if len(traffic_times) > 50 and max(traffic_times) - min(traffic_times) < 5:
            print(f"Potential botnet traffic from {ip}")
            found + 1
            
    print(f"Analysis completed, botnets found: {found}")

# Example usage
filename = 'coursework.pcap'

# Load the PCAP file
packets = rdpcap(filename)

detect_botnet(packets)

'''
In this function, we are looking for multiple devices communicating with many different ports in a short time span, 
which is indicative of a botnet.

You can extend the examples, by training the model on richer features and larger “normal” datasets to improve accuracy. 
Another enhancement would be to expand malware signatures to cover more attack types (e.g., buffer overflow, code injection).
'''