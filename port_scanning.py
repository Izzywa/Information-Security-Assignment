# port_scanning.py
from scapy.all import *
from collections import defaultdict

# Dictionary to store the number of connection attempts to each port
connection_attempts = defaultdict(int)
port_scanned = defaultdict(set)

def detect_port_scan(packet):
    if packet.haslayer(TCP) or packet.haslayer(UDP):
        # Extract source IP and destination port
        ip = packet[IP].src
        dest = packet[IP].dst
        port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
        
        # Increment the count of connection attempts to the destination port
        port_scanned[(ip, dest)].add(port)
        
        # Detect if there are too many attempts from the same IP to different ports
        

if __name__ == "__main__":
  # Generate synthetic packets
    packets = rdpcap('coursework.pcap')
    
    print("Starting Port Scanning Detection...")
    for packet in packets:
        detect_port_scan(packet)
      
    # Should actually check for attempts at multiple ports to the same destination IP
    print(port_scanned)
    for (ip,dest), ports in port_scanned.items():
        if len(port_scanned[(ip, dest)]) >= 10:
            print(f"Possible Port Scan Detected from {ip} to {dest} on ports: {port_scanned[(ip, dest)]}")