# network_analyser.py
import csv
import re
from scapy.all import rdpcap, IP, TCP, UDP, Ether, DNS, DNSQR, DNSRR
from manuf import manuf
from datetime import datetime
import chardet
from collections import defaultdict


def analyse_pcap_payloads(
    pcap_file,
    size_threshold=1500,
    repeated_conn_threshold=10,
    interval_spike_threshold=0.5
):
    '''
    10.10 Analysing Network Traffic with Python: Example applicatioin - network_analyser.py
    Generate a summary log of for each packets in the pcap file.
    '''
    # Load packets
    packets = rdpcap(pcap_file)

    # Lookups and trackers
    mac_lookup = manuf.MacParser()
    connection_attempts = defaultdict(int)
    time_intervals = defaultdict(list)
    previous_times = {}

    # Sensitive information patterns
    sensitive_info_patterns = [
        r'(?i)(password|passwd)[:=\s]+([^\s]+)',       # Passwords
        r'(?i)(\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4})',  # Credit card numbers
        r'(?i)(\d{3})\s?\d{2}\s?\d{4}'                 # Social Security Numbers (SSN)
    ]

    # Open CSV with explicit quoting to avoid escape errors
    with open('logs/packets_log.csv', 'w', newline='', encoding='utf-8') as csv_file:
        csv_writer = csv.writer(csv_file, quoting=csv.QUOTE_MINIMAL, escapechar='\\', doublequote=True)
        csv_writer.writerow([
            'Timestamp', 'Packet ID', 'Protocol', 'Source Port', 'Source IP', 'Destination Port', 'Destination IP',
            'Source MAC', 'Destination MAC', 'MAC Vendor', 'Size (bytes)',
            'Payload (decoded)', 'Sensitive Info', 'DNS Query', 'DNS Response',
            'Anomalies'
        ])

        print("Analysing packets...")
        for idx, packet in enumerate(packets, start=1):

            # Only process packets with an IP layer
            if not packet.haslayer(IP):
                continue

            # Timestamp
            ts_float = float(packet.time)
            timestamp = datetime.fromtimestamp(ts_float).strftime('%d %B %Y %H:%M:%S.')
            

            # IPs
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

            # Size
            size = len(packet)

            # Protocol
            protocol = 'Other'
            if packet.haslayer(TCP):
                protocol = 'TCP'
            else:
                if packet.haslayer(UDP):
                    protocol = 'UDP'
                    
            # Port 
            src_port = ''
            dst_port = ''
            if packet.haslayer(TCP):
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif packet.haslayer(UDP):
                srcport = packet[UDP].sport
                dst_port = packet[UDP].dport
                
            # Defaults
            payload_decoded = 'No Payload'
            src_mac = ""
            dst_mac = ""
            mac_vendor = ""
            dns_query = ""
            dns_response = ""
            sensitive_info = ""
            anomalies = []

            # MAC details
            if packet.haslayer(Ether):
                src_mac = packet[Ether].src
                dst_mac = packet[Ether].dst
                if src_mac is not None:
                    mac_vendor = mac_lookup.get_manuf(src_mac)

            # Anomaly: unusual packet size
            if size > size_threshold:
                anomalies.append(f"Unusual packet size: {size} bytes (above threshold)")
            else:
                if size < 40:
                    anomalies.append(f"Unusual packet size: {size} bytes (below typical Ethernet min)")

            # Repeated connection attempts
            connection_key = (src_ip, dst_ip)
            connection_attempts[connection_key] += 1
            if connection_attempts[connection_key] > repeated_conn_threshold:
                anomalies.append("Repeated connection attempts detected")

            # Time interval spike detection (per source IP)
            if src_ip in previous_times:
                interval = packet.time - previous_times[src_ip]
                time_intervals[src_ip].append(interval)
                average_interval = sum(time_intervals[src_ip]) / float(len(time_intervals[src_ip]))
                threshold_value = average_interval * interval_spike_threshold
                if interval < threshold_value:
                    anomalies.append(f"Spike in time intervals: {interval}")
            previous_times[src_ip] = packet.time

            # Transport payload (TCP/UDP)
            has_tcp = packet.haslayer(TCP)
            has_udp = packet.haslayer(UDP)

            if has_tcp or has_udp:
                if has_tcp:
                    transport_layer = packet[TCP]
                else:
                    transport_layer = packet[UDP]

                payload_bytes = bytes(transport_layer.payload)

                if payload_bytes is not None and len(payload_bytes) > 0:
                    try:
                        detection = chardet.detect(payload_bytes)
                        enc = detection.get('encoding')

                        if enc is not None:
                            decoded_payload = payload_bytes.decode(enc, errors='ignore')
                            payload_decoded = decoded_payload
                        else:
                            decoded_payload = payload_bytes.decode('utf-8', errors='ignore')
                            payload_decoded = decoded_payload

                        # Sensitive info search
                        found_items = []
                        for pattern in sensitive_info_patterns:
                            matches = re.findall(pattern, decoded_payload)
                            if matches:
                                # Convert matches (which might be tuples) to readable strings
                                for m in matches:
                                    found_items.append(str(m))
                        if len(found_items) > 0:
                            sensitive_info = "; ".join(found_items)

                    except Exception:
                        payload_decoded = 'Undecodable Payload'

            # DNS analysis
            if packet.haslayer(DNS):
                dns_layer = packet[DNS]

                # Query
                if dns_layer.qr == 0:
                    if packet.haslayer(DNSQR):
                        try:
                            qname = packet[DNSQR].qname
                            if qname is not None:
                                dns_query = qname.decode() if isinstance(qname, (bytes, bytearray)) else str(qname)
                        except Exception:
                            pass

                # Response
                if dns_layer.qr == 1:
                    if packet.haslayer(DNSRR):
                        try:
                            rdata = packet[DNSRR].rdata
                            if isinstance(rdata, (bytes, bytearray)):
                                dns_response = rdata.decode(errors='ignore')
                            else:
                                dns_response = str(rdata)
                        except Exception:
                            pass


            # Write CSV row
            csv_writer.writerow([
                timestamp,
                idx,
                protocol,
                src_port,
                src_ip,
                dst_port,
                dst_ip,
                src_mac,
                dst_mac,
                mac_vendor,
                size,
                payload_decoded,
                sensitive_info,
                dns_query,
                dns_response,
                "; ".join(anomalies)
            ])
            