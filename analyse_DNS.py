# analyse_DNS_v2.py
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, IP
from collections import defaultdict

# Load PCAP file
filename = 'coursework.pcap'
packets = rdpcap(filename)

# Define thresholds and data structures
QUERY_THRESHOLD = 10
LARGE_QUERY_THRESHOLD = 100
FAST_FLUX_THRESHOLD = 5
suspicious_tlds = ['.xyz', '.top', '.info']
dns_queries = defaultdict(int)
nxdomain_count = 0
large_queries = []
suspicious_queries = []
domain_to_ips = defaultdict(set)
dns_servers = defaultdict(int)

# Analyse packets
for packet in packets:
    if packet.haslayer(DNS):
        # DNS Query
        if packet[DNS].qd and packet[DNS].qr == 0:
            query = packet[DNSQR].qname.decode()
            src_ip = packet[IP].src
            dns_queries[src_ip] += 1

            # Large queries (DNS tunnelling)
            if len(query) > LARGE_QUERY_THRESHOLD:
                large_queries.append(query)

            # Suspicious TLD queries
            for tld in suspicious_tlds:
                if query.endswith(tld):
                    suspicious_queries.append(query)

        # DNS Response
        if packet[DNS].an and packet[DNS].qr == 1:
            for i in range(packet[DNS].ancount):
                answer = packet[DNS].an[i]
                if isinstance(answer, DNSRR):
                    domain_to_ips[answer.rrname.decode()].add(answer.rdata)

        # NXDomain detection
        if packet[DNS].rcode == 3:
            nxdomain_count += 1

# Output analysis results
print("\nHigh DNS Query Volume:")
for ip, count in dns_queries.items():
    if count > QUERY_THRESHOLD:
        print(f"{ip} made {count} DNS queries")

print(f"\nTotal NXDomain responses: {nxdomain_count}")

print("\nLarge DNS Queries (Potential DNS Tunnelling):")
for query in large_queries:
    print(f"Large Query: {query}")

print("\nSuspicious TLD Queries:")
for query in suspicious_queries:
    print(f"Suspicious Query: {query}")

print("\nPotential Fast-Flux Domains:")
for domain, ips in domain_to_ips.items():
    if len(ips) > FAST_FLUX_THRESHOLD:
        print(f"Domain: {domain} -> IPs: {ips}")