# find_suspicious_servers.py
from scapy.all import rdpcap, IP, UDP, TCP, DNS
from collections import defaultdict
import ipaddress

def is_private_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_private or ip.startswith("127.")
    except ValueError:
        return False

def find_suspicious_servers(packets, allowed_resolvers=None, check_port_53=True):
    # Scan DNS queries and count which servers are being queried.
    # Optionally flag servers that are not in an allow list.
    
    if allowed_resolvers is None:
        # Fill this with your approved DNS resolvers
        # Example: {"10.0.0.53", "8.8.8.8", "1.1.1.1"}
        allowed_resolvers = set()

    counts_by_server = defaultdict(int)
    clients_by_server = defaultdict(set)

    for pkt in packets:
        if not pkt.haslayer(DNS) or not pkt.haslayer(IP):
            continue

        dns = pkt[DNS]
        # qr == 0 means this packet is a query
        if dns.qr != 0 or not dns.qd:
            continue

        if check_port_53:
            is_dns_port = (
                (pkt.haslayer(UDP) and pkt[UDP].dport == 53) or
                (pkt.haslayer(TCP) and pkt[TCP].dport == 53)
            )
            if not is_dns_port:
                continue

        server_ip = pkt[IP].dst
        client_ip = pkt[IP].src

        counts_by_server[server_ip] += 1
        clients_by_server[server_ip].add(client_ip)

    # Print a summary sorted by query count
    print("DNS resolvers observed (sorted by queries):")
    for server, count in sorted(counts_by_server.items(), key=lambda x: (-x[1], x[0])):
        scope = "private" if is_private_ip(server) else "public"
        print(f"  {server}  queries={count}  clients={len(clients_by_server[server])}  scope={scope}")

    # If an allow list is provided, highlight anything outside it
    if allowed_resolvers:
        print("\nResolvers not in the allow list:")
        flagged = False
        for server, count in sorted(counts_by_server.items(), key=lambda x: (-x[1], x[0])):
            if server not in allowed_resolvers:
                scope = "private" if is_private_ip(server) else "public"
                print(f"  {server}  queries={count}  clients={len(clients_by_server[server])}  scope={scope}")
                flagged = True
        if not flagged:
            print("  None")

# Load the PCAP file
filename = "coursework.pcap"
packets = rdpcap(filename)

# Optional: provide your approved resolvers
allowed = set()
# allowed = set()

find_suspicious_servers(packets, allowed_resolvers=allowed)