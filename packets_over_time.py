from scapy import rdpcap, IP, TCP, UDP
from collections import defaultdict
import matplotlib.pyplot as plt
import numpy as np

packet_patterns = defaultdict(list)

def packet_time(packets):
    for packet in packets:
        if packet.haslayer(IP):
            window = int(packet.time)
            if packet.haslayer(TCP):
                packet_patterns[window].append(len(packet[TCP].payload))
            elif packet.haslayer(UDP):
                packet_patterns[window].append(len(packet[UDP].payload))

    return packet_patterns

if __name__ == "__main__":
    packets = rdpcap('coursework.pcap')
    packet_time(packets)
    print(packet_patterns)