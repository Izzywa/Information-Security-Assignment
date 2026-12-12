import networkx as nx
from scapy.all import rdpcap, IP, Ether, TCP, UDP, DNS, DNSQR, DNSRR, Raw
import matplotlib.pyplot as plt
import ipaddress
from collections import defaultdict
import csv
from manuf import manuf
from datetime import datetime
import re
import numpy as np

dns_queries = defaultdict(lambda: {'timestamp': '', 'response': None}) # timestamp, response
get_requests = defaultdict(lambda: {'url': '', 'timestamp': '', 'request_details': '', 'response_details': None, 'response_time': None})
mac_info_set = defaultdict(set) # (mac, vendor) : set(ip addresses)
port_counter = defaultdict(lambda: { 'outbound': 0, 'inbound': 0 }) # (ip, port) : {outbound count, inbound count}

def ip_type(ip):
    '''
    Returns the type of the IP address.
    
    :param ip: IP address as a string.
    '''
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

def pcap_summary(packets):
    '''
    Summarise the pcap file with total packets, start time, end time, duration, and average packet size.
    Stores the summary into logs/summary_log.csv file.
    '''
    packet_count = len(packets)
    start_time = int(packets[0].time)
    end_time = int(packets[-1].time)
    duration = end_time - start_time
    average_packet_size = sum(len(packet) for packet in packets) / packet_count if packet_count > 0 else 0
    
    with open('logs/summary_log.csv', 'w', newline='', encoding='utf-8') as s_csv:
        s_writer = csv.writer(s_csv)
        s_writer.writerow([
            'Total Packets', 
            'Start Time', 
            'End Time', 
            'Duration (seconds)', 
            'Average Packet Size (bytes)'
            ])
        s_writer.writerow([
            packet_count, 
            datetime.fromtimestamp(start_time).strftime('%d %B %Y %H:%M:%S'), 
            datetime.fromtimestamp(end_time).strftime('%d %B %Y %H:%M:%S'), 
            str(duration) + ' seconds', 
            f"{average_packet_size:.2f}",
            ])
    
def network_structure_graph(packets):
    '''
    9.10 Analysing Network Traffic with Python: Identifying Hardware Devices in PCAP files
    - Network intrusion.ipynb
    Creates a network structure graph from a pcap file to visualise IP connections and metadata.
    Figure saved to image/network_intrusion.png.
    :param packets: List of packets from the pcap file.
    '''
    print('Generating network structure graph...')
    ips = []
    metadata = defaultdict(list)
    MAC = defaultdict(str)
    
    # analyse the packets
    for packet in packets:
        if packet.haslayer(IP):
            src_IP = packet[IP].src
            dst_IP = packet[IP].dst
            src_MAC = packet[Ether].src
            dst_MAC = packet[Ether].dst
            payload_size = len(packet[IP].payload)
            
            ips.append((src_IP, dst_IP))
            metadata[src_IP].append(payload_size)
            MAC[src_IP] = src_MAC
            MAC[dst_IP] = dst_MAC
    
    # create the graph, value for each node is total bytes sent FROM that node
    plt.figure(figsize=(15, 15))
    G = nx.MultiDiGraph(ips)
    for i in list(G.nodes()):
        G.nodes.get(i, {})['value'] = sum(metadata.get(i,[]))
    pos = nx.circular_layout(G)
    node_color = [G.degree(v) for v in G]
    node_size = [0.05 * nx.get_node_attributes(G, 'value')[v] for v in G]
    
    nx.draw_networkx(
        G,
        pos,
        node_size = node_size,
        node_color = node_color,
        alpha = 0.5,
        cmap = plt.cm.RdYlBu,
        with_labels = False
    )
    
    # Add IP and MAC address labels
    for ip in MAC.keys():
        x, y = pos[ip]
        plt.text(x, y-0.03, s=f"{ip}\n {ip_type(ip)}", horizontalalignment='center')
        plt.text(x, y-0.12, s=MAC[ip], bbox=dict(facecolor='orange', alpha=0.9), horizontalalignment='center')       
    
    plt.title('Network Intrusion Detection Graph')
    plt.savefig('image/network_intrusion.png', dpi=300, bbox_inches='tight')  
    print('Network structure graph saved to image/network_intrusion.png')
 
def analyse_hardware_from_pcap(packets):
    '''
    9.10 Analysing Network Traffic with Python: Identifying Hardware Devices in PCAP files
    - hardware_detection.py
    Analyse and prints out hardware devices in the pcap file by looking up MAC addresses.
    Stores the findings into a logs/hardware_detection_log.csv file.
    :param packets: List of packets from the pcap file.
    '''
    print("Detecting hardware devices from MAC addresses...\n")
    # Create a manufacturer lookup instance
    mac_lookup = manuf.MacParser()

    # Iterate through the packets in the PCAP file
    for packet in packets:
        # We are interested in Ethernet frames, which contain MAC addresses
        if packet.haslayer(Ether):
            ether_layer = packet[Ether]
            src_mac = ether_layer.src
            dst_mac = ether_layer.dst
            src_ip = packet[IP].src if packet.haslayer(IP) else 'N/A'
            dst_ip = packet[IP].dst if packet.haslayer(IP) else 'N/A'

            # Lookup manufacturer information for source MAC
            src_vendor = mac_lookup.get_manuf(src_mac)
            if src_vendor:
                mac_info_set[(src_mac, src_vendor)].add(src_ip)

            # Lookup manufacturer information for destination MAC
            dst_vendor = mac_lookup.get_manuf(dst_mac)
            if dst_vendor:
                mac_info_set[(dst_mac, dst_vendor)].add(dst_ip)
    
    # Save to CSV file 
    with open('logs/hardware_detection_log.csv', 'w', newline='', encoding='utf-8') as hw_csv:
        hw_writer = csv.writer(hw_csv)
        hw_writer.writerow(['MAC Address', 'Vendor', 'Associated IP Addresses'])
        for (mac, vendor), ip_addresses in mac_info_set.items():
            ip_list = ", ".join(ip_addresses)
            hw_writer.writerow([mac, vendor, ip_list])
    print('Hardware detection log saved to logs/hardware_detection_log.csv\n')
    
def packet_connections(packet, total_count):
    '''
    Analyze packets to count outgoing connections per destination IP.
    Adds to total_connections dictionary.
    :param packet: A single packet from the pcap file.
    :param total_count: Dictionary to store connection counts and byte totals per IP.
    '''
    if packet.haslayer(IP) and (packet.haslayer(TCP) or packet.haslayer(UDP)):
        dest_ip = packet[IP].dst
        src_ip = packet[IP].src
        packet_length = len(packet)
        total_count[dest_ip]['Source'] += 1
        total_count[src_ip]['Destination'] += 1
        total_count[dest_ip]['Received'] += packet_length
        total_count[src_ip]['Sent'] += packet_length
        
def plot_packet_size_per_ip(total_count):
    '''
    Creates 2 bar graphs to visualise the number of connections and total bytes sent and received per IP.
    images saved to image/packet_bytes_by_ip.png and image/packet_connections_by_ip.png.
    :param total_count: Dictionary with connection counts and byte totals per IP.
    '''
    ips = total_count.keys()
    source = [total_count[ip]['Source'] for ip in ips]
    destination = [total_count[ip]['Destination'] for ip in ips]
    received = [total_count[ip]['Received'] for ip in ips]
    sent = [total_count[ip]['Sent'] for ip in ips]
    
    x = np.arange(len(ips))
    width = 0.25 
    multiplier = 0

    # Plot bar graphs for total bytes sent and received per IP
    fig, ax = plt.subplots(layout='constrained')
    cmap = plt.get_cmap('RdYlBu')

    for ip, measurement in zip(['Received', 'Sent'], [received, sent]):
        offset = width * multiplier
        rects = ax.bar(x + offset, measurement, width, label=ip, color=cmap(multiplier / 3))
        multiplier += 1
        
    ax.set_ylabel('bytes')
    ax.set_title('Packet bytes by IP')
    ax.set_xticks(x)
    ax.set_xticklabels(list(ips), rotation='vertical')
    ax.legend(loc='upper right', ncols=3)

    plt.savefig('image/packet_bytes_by_ip.png', dpi=300, bbox_inches='tight')
    
    # Plot bar graphs for total connections sent and received per IP
    fig, ax = plt.subplots(layout='constrained')
    cmap = plt.get_cmap('PuOr')
    multiplier = 0
    
    for ip, measurement in zip(['Received', 'Sent'], [destination, source]):
        offset = width * multiplier
        rects = ax.bar(x + offset, measurement, width, label=ip, color=cmap(multiplier / 3))
        multiplier += 1
        
    ax.set_ylabel('Total Packets')
    ax.set_title('Total Packets by IP')
    ax.set_xticks(x)
    ax.set_xticklabels(list(ips), rotation='vertical')
    ax.legend(loc='upper right', ncols=3)

    plt.savefig('image/packet_connections_by_ip.png', dpi=300, bbox_inches='tight')

def analyse_malware_activities(packets):
    '''
    Analyse the pcap file for suspicious HTTP requests and DNS queries.
    Match the DNS queries and the HTTP GET requests with their responses.
    logs the findings into logs/dns_queries_log.csv and logs/http_get_requests_log.csv
    :param packets: List of packets from the pcap file.
    '''
    print('Analysing malware activities...')
    
    for packet in packets:
        # Extract DNS queries and responses
        if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:
            src_ip = packet[IP].src
            query_name = packet[DNSQR].qname.decode()
            packet_time = datetime.fromtimestamp(float(packet.time)).strftime('%d %B %Y %H:%M:%S')
            dns_queries[(src_ip, query_name)]['timestamp'] = packet_time
        if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 1:
            dest_ip = packet[IP].dst
            response_name = packet[DNSRR].rrname.decode()
            if (dest_ip, response_name) in dns_queries:
                answers = []
                for i in range(packet[DNS].ancount):
                    answer = packet[DNS].an[i]
                    answers.append(answer.rdata)
                dns_queries[(dest_ip, response_name)]['response'] = ','.join(answers)
        
        # Extract HTTP GET requests and responses
        if packet.haslayer(IP) and packet.haslayer(TCP):
            src_ip = packet[IP].src
            dest_ip = packet[IP].dst
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            packet_time = datetime.fromtimestamp(float(packet.time)).strftime('%d %B %Y %H:%M:%S')
            if not packet.haslayer(Raw):
                continue
            # HTTP GET request
            if dport == 80 :
                raw_data = packet[Raw].load
                if b"GET" in raw_data:
                    http_payload = raw_data.decode('utf-8', errors='ignore')
                    match = re.search(r"GET\s(\/.*)\sHTTP\/", http_payload)  
                    if match:
                        requested_url = match.group(1)
                        src_ip = packet[IP].src
                        dest_ip = packet[IP].dst
                        get_requests[(src_ip, dest_ip, requested_url)]['url'] = requested_url
                        get_requests[(src_ip, dest_ip, requested_url)]['timestamp'] = packet_time
                        get_requests[(src_ip, dest_ip, requested_url)]['request_details'] = http_payload
            # HTTP Response
            if sport == 80 :
                raw_data = packet[Raw].load
                http_payload = raw_data.decode('utf-8', errors='ignore')
                match = re.search(r"HTTP\/[0-9\.]+\s(\d{3})", http_payload)
                if match:
                    dest_ip = packet[IP].dst
                    src_ip = packet[IP].src
                    for key in get_requests.keys():
                        # Match response to the corresponding request
                        if key[0] == dest_ip and key[1] == src_ip and get_requests[key]['response_details'] is None:
                            get_requests[key]['response_details'] = http_payload
                            get_requests[key]['response_time'] = packet_time
    
    # log potential malware activities in csv file
    with open('logs/dns_queries_log.csv', 'w', newline='', encoding='utf-8') as dns_csv:
        dns_writer = csv.writer(dns_csv, quoting=csv.QUOTE_ALL, escapechar='\\')
        dns_writer.writerow(['Source IP', 'Query Name', 'Timestamp', 'Response'])
        for (src_ip, query_name), details in dns_queries.items():
            dns_writer.writerow([src_ip, query_name, details['timestamp'], details['response']])
            
    with open('logs/http_get_requests_log.csv', 'w', newline='', encoding='utf-8') as http_csv:
        http_writer = csv.writer(http_csv, quoting=csv.QUOTE_ALL, escapechar='\\')
        http_writer.writerow(['Source IP', 'Destination IP', 'Requested URL', 'Timestamp', 'Request Details', 'Response Details'])
        for (src_ip, dest_ip, url), details in get_requests.items():
            http_writer.writerow([src_ip, dest_ip, url, details['timestamp'], details['request_details'], details['response_details']])
            
    print('Malware activities investigation logs saved to logs/dns_queries_log.csv and logs/http_get_requests_log.csv\n')
    
def port_analysis(packets):
    '''
    Analyse ports used and plot time vs destination port number for ephemeral ports.
    Logs the port usage into logs/ports_log.csv.
    Figure saved to image/time_vs_ephemeral_ports.png.
    :param packets: List of packets from the pcap file.
    '''
    print('Analysing ports used by suspicious IPs...')
    for packet in packets:
        if packet.haslayer(TCP):
            src_ip = packet[IP].src
            dest_ip = packet[IP].dst
            port = packet[TCP].dport
            port_counter[src_ip, port]['outbound'] += 1
            port_counter[dest_ip, port]['inbound'] += 1
                
        elif packet.haslayer(UDP):
            src_ip = packet[IP].src
            dest_ip = packet[IP].dst
            port = packet[UDP].dport
            port_counter[src_ip, port]['outbound'] += 1
            port_counter[dest_ip, port]['inbound'] += 1
                
                
    with open('logs/ports_log.csv', 'w', newline='', encoding='utf-8') as port_csv:
        port_writer = csv.writer(port_csv)
        port_writer.writerow(['IP', 'Port', 'Outbound Count', 'Inbound Count'])
        for (ip, port), counts in port_counter.items():
            port_writer.writerow([ip, port, counts['outbound'], counts['inbound']])
            
    print('Suspicious IP ports analysis log saved to logs/ports_log.csv\n')
    
    start_time = None
    ports = []
    for packet in packets:
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            if start_time is None:
                start_time = int(packet.time)
            time = int(packet.time) - start_time
            port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
            if port > 49151:
                ports.append((time, port))
            
    plt.figure(figsize=(10, 4))
    times, port_numbers = zip(*ports)
    plt.scatter(times, port_numbers, color='salmon', s=10)
    plt.xlabel("Time since first packet (seconds)")
    plt.ylabel("Destination Port Number")
    plt.title("Time vs Destination Port Number for Ephemeral Ports")
    plt.grid(True)
    plt.savefig('image/time_vs_ephemeral_ports.png', dpi=300, bbox_inches='tight')
    print('Time vs Destination Port Number graph for Ephemeral Ports saved to image/time_vs_ephemeral_ports.png\n')
    
def time_total_bytes_graph(packets):
    '''
    Map the total bytes transferred per second over time.
    Mark the times of HTTP GET requests and DNS responses on the graph.
    Saves the graphs to image/time_total_bytes_GET_graph.png and image/time_total_bytes_DNS_graph.png.
    :param packets: List of packets from the pcap file.
    '''
    print('Generating Time vs Total Bytes per Second graphs...')
    time_packet = defaultdict(list)
    requests =[]
    dns_resp = defaultdict(int)
    start_time = None
    
    for packet in packets:
        if packet.haslayer(IP):
            if start_time is None:
                start_time = int(packet.time)
            window = int(packet.time) - start_time
            if packet.haslayer(TCP) or packet.haslayer(UDP):
                packet_length = len(packet)
                time_packet[window].append(packet_length)
                
        if packet.haslayer(TCP) and packet.haslayer(Raw):
            raw_data = packet[Raw].load
            if b"GET" in raw_data:
                http_payload = raw_data.decode('utf-8', errors='ignore')
                match = re.search(r"GET\s(\/.*)\sHTTP\/", http_payload)
                if match:
                    requests.append(int(packet.time) - start_time)
                    
        if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 1:
            for i in range(packet[DNS].ancount):
                answer = packet[DNS].an[i]
                if isinstance(answer, DNSRR):
                    dns_resp[answer.rrname.decode()] = int(packet.time) - start_time
    
    time = sorted(time_packet.keys())
    total_bytes = [sum(time_packet[t]) for t in time]
    
    # Plot time vs total bytes graph with time of dns queries marked
    plt.figure(figsize=(10, 4))
    plt.plot(time, total_bytes, color='blue', linewidth=1)
    for get in requests:
        plt.axvline(x=get, color='orange', linestyle='--', label='GET Request' if get == requests[0] else "")
    # Download was detected in the response to the first GET request
    key = list(get_requests.keys())[0]
    dt = datetime.strptime(get_requests[key]['response_time'], "%d %B %Y %H:%M:%S")
    download_time = dt.timestamp() - start_time
    plt.axvline(x=download_time, color='red', linestyle='--', label='Download')
    plt.legend()
    plt.xlabel("Time since first packet (seconds)")
    plt.ylabel("Total bytes per second (bytes)")
    plt.title("Time vs Total Bytes per Second")
    plt.grid(True)
    plt.savefig('image/time_total_bytes_GET_graph.png', dpi=300, bbox_inches='tight')
    print('Time vs Total Bytes graph with GET requests saved to image/time_total_bytes_GET_graph.png')
    
    # Plot time vs total bytes graph with time of http get requests marked
    colors = plt.colormaps.get_cmap('tab10').resampled(len(dns_resp))

    plt.figure(figsize=(10, 4))
    plt.plot(time, total_bytes, color='salmon', linewidth=1)
    for idx, (dns_name, dns_time) in enumerate(dns_resp.items()):
        plt.axvline(x=dns_time, color=colors(idx), linestyle='--', label=f'DNS Response: {dns_name}' )
    plt.legend()
    plt.xlabel("Time since first packet (seconds)")
    plt.ylabel("Total bytes per second (bytes)")
    plt.title("Time vs Total Bytes per Second")
    plt.grid(True)
    plt.savefig('image/time_total_bytes_DNS_graph.png', dpi=300, bbox_inches='tight')
    print('Time vs Total Bytes graph with DNS responses saved to image/time_total_bytes_DNS_graph.png')
    
def packet_pattern_analysis(packets):
    '''
    Analyse detailed packet patterns over time for each source IP.
    Also highlights packets from a known infected device (10.10.15.101) and marks MTU and minimum Ethernet frame size.
    Saves the graph to image/packet_size_over_time_per_ip.png.
    :param packets: List of packets from the pcap file.
    '''
    print('Analysing packet patterns over time per source IP...')
    source_ip_packets = defaultdict()
    start_time = None
    infected_device = []
    
    for packet in packets:
        if packet.haslayer(IP):
            if start_time is None:
                start_time = int(packet.time)
            window = int(packet.time) - start_time
            if packet.haslayer(TCP) or packet.haslayer(UDP):
                source_ip = packet[IP].src
                packet_size = len(packet)
                # Separate infected device packets
                if source_ip == '10.10.15.101':
                    infected_device.append((window, packet_size))
                else:
                    source_ip_packets.setdefault(source_ip, []).append((window, packet_size))
                
    cmap = plt.get_cmap('plasma')
    plt.figure(figsize=(10, 30))
    for idx, ip in enumerate(source_ip_packets):
        time, size = zip(*source_ip_packets[ip])
        plt.scatter(
            size, 
            time, 
            s=15, 
            label=ip, 
            alpha=0.6,
            color=cmap(idx / len(source_ip_packets))
            )
    if infected_device:
        inf_time, inf_size = zip(*infected_device)
        plt.scatter(
            inf_size,
            inf_time,
            s=10,
            marker='v',
            color='red',
            alpha=0.5,
            label='Infected device (10.10.15.101)',
            zorder=5
        )
    # Mark MTU and minimum Ethernet frame size
    plt.axvline(x=1500, color='red', linestyle='--', label='Maximum Transmission Unit')
    plt.axvline(x=64, color='blue', linestyle='--', label='Minimum Ethernet Frame')
    plt.xlabel("Packet Size (bytes)")
    plt.ylabel("Time since first packet (seconds)")
    plt.title("Packet Size over Time by Source IP")
    plt.gca().invert_yaxis()
    plt.legend(
        loc='center left',
        bbox_to_anchor=(1.02, 0.5),
        borderaxespad=0
    )
    plt.grid(True)          
    plt.savefig('image/packet_size_over_time_per_ip.png', dpi=300, bbox_inches='tight')    
    print('Packet size over time per source IP graph saved to image/packet_size_over_time_per_ip.png\n')      
 
def packet_size_percentage(packets):
    '''
    Analyse the distribution of packet size transferred to 10.10.15.101
    Pie chart saved to image/source_ip_packet_size_percentage.png.
    :param packets: List of packets from the pcap file.
    '''
    source_ip_packets = defaultdict(int)
    for packet in packets:
        if packet.haslayer(IP) and packet[IP].dst == '10.10.15.101':
            source_ip = packet[IP].src
            source_ip_packets[source_ip] += len(packet)
            
    fig, ax = plt.subplots()
    ax.pie(source_ip_packets.values(), autopct='%1.1f%%', colors=plt.colormaps['tab20'].colors,
        startangle=90,)
    ax.legend(
        loc='upper left', labels=source_ip_packets.keys(),
        bbox_to_anchor=(1.02, 0.5),
        borderaxespad=0
        )
    ax.set_title('Percentage of data sent to 10.10.15.101')
    plt.savefig('image/source_ip_packet_size_percentage.png', dpi=300, bbox_inches='tight')
    print('Source IP packet size percentage pie chart saved to image/source_ip_packet_size_percentage.png\n')
   
if __name__ == "__main__":
    print('Analysing pcap file...\n')
    try:
        packets = rdpcap('coursework.pcap')
        
        # View the overall network structure
        network_structure_graph(packets)
        
        # Analyse the hardware in the pcap file
        analyse_hardware_from_pcap(packets)
        
        # Analyse the network connections and data transfer in the pcap file
        total_count = defaultdict(lambda: {'Source': 0, 'Destination': 0, 'Received': 0, 'Sent': 0})
        for packet in packets:
            packet_connections(packet, total_count)
        plot_packet_size_per_ip(total_count)
        
        # Further analysis the IP that sent data to the 10.10.15.101 due to suspicuous volume of data
        packet_size_percentage(packets)
        
        # Due to high inbound traffic from external network, do further analysis on DNS qeuries and HTTP GET requests
        analyse_malware_activities(packets)
        
        # Investigate time vs total bytes graph with suspicious activities marked
        packet_pattern_analysis(packets)
        # Detailed time vs total bytes graph per IPs to investigate packet patterns by each source IP
        time_total_bytes_graph(packets)
        
        # Port analysis on ports used to support hypothesis of malware activity
        port_analysis(packets)
        
        # Pcap summary
        pcap_summary(packets)
    
        print('Analysis complete.')
    except FileNotFoundError:
        print('Error: coursework.pcap file not found. Please ensure the pcap file is in the correct location.')