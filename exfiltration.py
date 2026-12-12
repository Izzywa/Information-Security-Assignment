# exfiltration.py
import os
import socket
from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import matplotlib.pyplot as plt
import numpy as np

# Dictionary to store the number of outgoing connections per IP

def packet_connections(packet):
    if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
        # Extract destination IP address and packet length
        dest_ip = packet[IP].dst
        
        # Increment the count of outgoing connections to the destination IP
        total_connections[dest_ip] += 1
        
def packet_dest_bytes(packet):
    if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
        dest_ip = packet[IP].dst
        packet_length = len(packet)
        
        # Increment the total bytes sent to the destination IP
        total_dest_bytes[dest_ip] += packet_length

def packet_src_bytes(packet):
    if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
        src_ip = packet[IP].src
        packet_length = len(packet)
        
        # Increment the total bytes sent from the source IP
        total_src_bytes[src_ip] += packet_length

def plot_top_5(data_dict, title, ylabel, xlabel, image_name, color='skyblue'):
        # Sort the dictionary by values and get the top 5 entries
        sorted_data = sorted(data_dict.items(), key=lambda x: x[1], reverse=True)[:5]
        ips, values = zip(*sorted_data) if sorted_data else ([], [])
        
        # Create a bar plot
        plt.figure(figsize=(10, 6))
        bars = plt.bar(ips, values, color=color)
        plt.xlabel(xlabel)
        plt.ylabel(ylabel)
        plt.title(title)
        plt.xticks(rotation=45)
        
        # Add value labels on top of the bars
        for bar in bars:
            yval = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2, yval + 0.05*yval, int(yval), ha='center', va='bottom')
        
        plt.savefig(f'image/{image_name}.png', dpi=300, bbox_inches='tight')
        

if __name__ == "__main__":
    packets = rdpcap('coursework.pcap')
    total_connections = defaultdict(int)
    total_dest_bytes = defaultdict(int)
    total_src_bytes = defaultdict(int)
    for packet in packets:
        packet_connections(packet)
        packet_dest_bytes(packet)
        packet_src_bytes(packet)    
        
    # Plotting the results
    plot_top_5(total_connections, 'Top 5 Destination IPs by Number of Outgoing Connections', 'Number of Connections', 'Destination IP Address', 'Top_5_Connections')
    plot_top_5(total_dest_bytes, 'Top 5 Destination IPs by Total Bytes Sent', 'Total Bytes Sent', 'Destination IP Address', 'Top_5_Destination_Bytes', color='lightgreen')
    plot_top_5(total_src_bytes, 'Top 5 Source IPs by Total Bytes Sent', 'Total Bytes Sent', 'Source IP Address', 'Top_5_Source_Bytes', color='salmon')