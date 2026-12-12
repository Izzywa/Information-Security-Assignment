# top_ports.py

from collections import Counter
from pathlib import Path
from scapy.all import PcapReader, TCP, UDP, rdpcap, IP

CURRENT_DIR = Path(__file__).parent.resolve()
FILENAME = CURRENT_DIR / "coursework.pcap"   # The PCAP file we will analyse
TOP_K = 5                            # How many top ports to show

dports = Counter()  # Counter for destination ports

# Read packets one at a time (streaming).
with PcapReader(str(FILENAME)) as pcap:
    for pkt in pcap:
        # If packet has TCP, record its destination port
        if pkt.haslayer(TCP):
            dports[pkt[TCP].dport] += 1
        # If packet has UDP, record its destination port
        elif pkt.haslayer(UDP):
            dports[pkt[UDP].dport] += 1

# Print the top-k ports in order of frequency
print(f"Top {TOP_K} destination ports")
for port, n in dports.most_common(TOP_K):
    # {port:>5} right-aligns the port number
    # {n:7,d} prints the count with commas
    print(f"  {port:>5}  {n:7,d}")

suspicious_ip_dport = Counter()
suspicious_ip_sport = Counter()
# find the port used by the suspiious ip
packets = rdpcap('coursework.pcap')
for pkt in packets:
    if pkt.haslayer(TCP):
        if pkt[IP].src == '10.10.15.101':
            suspicious_ip_sport[pkt[TCP].sport] += 1
        elif pkt[IP].dst == '10.10.15.101':
            suspicious_ip_dport[pkt[TCP].dport] += 1
    elif pkt.haslayer(UDP):
        if pkt[IP].src == '10.10.15.101':
            suspicious_ip_sport[pkt[UDP].sport] += 1
        elif pkt[IP].dst == '10.10.15.101':
            suspicious_ip_dport[pkt[UDP].dport] += 1

print("\nSuspicious IP destination ports:")
for port, n in suspicious_ip_dport.most_common():
    print(f"  {port:>5}  {n:7,d}")
print("\nSuspicious IP source ports:")
for port, n in suspicious_ip_sport.most_common():
    print(f"  {port:>5}  {n:7,d}")