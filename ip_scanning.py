# detect_ip_scanning.py
from scapy.all import rdpcap, IP, TCP
from pathlib import Path

def detect_ip_scanning(pcap_file, threshold=50):
    fanout = {}
    packets = rdpcap(pcap_file)
    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            tcp = pkt[TCP]
            # SYN set, ACK not set = initial handshake packet
            if tcp.flags & 0x02 and not (tcp.flags & 0x10):
                s = pkt[IP].src
                d = (pkt[IP].dst, tcp.dport)
                fanout.setdefault(s, set()).add(d)
    for src, dests in fanout.items():
        if len(dests) >= threshold:
            print(f"Possible scanner {src} -> {len(dests)} unique (IP,port)")
# Usage
BASE_DIR = Path(__file__).resolve().parent
filename = BASE_DIR / 'coursework.pcap'

detect_ip_scanning(str(filename), threshold=50)