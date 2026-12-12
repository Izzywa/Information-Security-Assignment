import pandas as pd
import networkx as nx
import binascii
from scapy.all import rdpcap, IP, Ether
import ipaddress
import matplotlib.pyplot as plt

def ip_type(ip):
    address = ipaddress.ip_address(ip)
    if address.is_private:
        return "Private IP"
    elif address.is_global:
        return "Public IP"
    elif address.is_loopback:
        return "Loopback IP"
    elif address.is_multicast:
        return "Multicast IP"
    elif address.is_reserved:
        return "Reserved IP"
    elif address.is_link_local:
        return "Link-local IP"
    
plt.figure(figsize=(3, 3))

packets = rdpcap('coursework.pcap')

ips = []
metadata = {}
MAC = {}

for pkt in packets:
    if pkt.haslayer('IP'):
        src_IP = pkt[IP].src
        dst_IP = pkt[IP].dst
        src_MAC = pkt[Ether].src
        dst_MAC = pkt[Ether].dst
        payload_size = len(pkt[IP].payload)
        
        ips.append([src_IP, dst_IP])
        metadata.setdefault(src_IP, [payload_size]).append(payload_size)
        MAC[src_IP] = src_MAC
        MAC[dst_IP] = dst_MAC

# Create a large plot area
plt.figure(figsize =(12, 15))

# Create the graph strcuture from the adjacency list
G = nx.MultiDiGraph(ips)

# We set the value attribute for each of the nodes and store the total sum of bytes sent from that node.
for i in list(G.nodes()):
    G.nodes.get(i, {})['value'] = sum(metadata.get(i, []))
    
# Get the positions of the nodes for customising the labels later.
pos = nx.circular_layout(G)

# Customise the colours and node size based on total packets sent
node_color = [G.degree(v) for v in G]

# We scale the node size down to fit into the plot area
node_size = [0.05 * nx.get_node_attributes(G, 'value')[v] for v in G] 

# Construct the network graph visualisation
nx.draw_networkx(
    G, 
    pos, 
    node_size = node_size, 
    node_color = node_color, 
    alpha = 0.5, 
    cmap = plt.cm.RdYlBu, 
    with_labels = False
)

# Add the hardware device MAC address to the plot
for ip in MAC.keys():
    x, y = pos[ip]
    plt.text(x, y-0.03, s=f"{ip}\n {ip_type(ip)}", horizontalalignment='center')
    plt.text(x, y-0.12, s=MAC[ip], bbox=dict(facecolor='orange', alpha=0.9), horizontalalignment='center')
    
plt.title('Network Intrusion Detection Graph')
plt.savefig('image/network_intrusion.png', dpi=300, bbox_inches='tight')