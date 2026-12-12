# Network Malicious Activity Analysis

This assignment analyses `coursework.pcap` to investigate suspected ransomware activity observed on 16 October 2019. The five-minute capture contains 5,688 packets, mostly TCP. The findings and response recommendations are documented in the [incident report (PDF)](report/X42e0cd56_1_26e.pdf).

## Method

The Python analysis uses Scapy to read packets and extract timestamps, protocols, IP and MAC addresses, ports, DNS queries, and HTTP activity. MAC vendors are identified with `manuf`; traffic volume and packet timing are aggregated to identify unusual transfers, spikes, repeated activity, and ephemeral-port patterns. The report also compares observed domains and IP addresses with URLhaus, ANY.RUN, Tor Metrics, and IPQualityScore.

The evidence suggests a likely malware download and subsequent command-and-control activity involving the HP device (`10.10.15.101`). These are investigative indicators: the PCAP alone cannot confirm that ransomware encryption occurred.

## Report and supporting evidence

The report documents external research used to corroborate the packet analysis, including checking Tor Metrics for historical Tor relay information and consulting URLhaus, ANY.RUN, and IPQualityScore for domain and IP context. These lookups are supporting context, not proof on their own that an address was malicious. Packet-log screenshots and the network diagram are stored in [`answer/evidence/`](answer/evidence/); charts are in [`answer/image/`](answer/image/).

## Libraries

- **Scapy** - PCAP packet parsing
- **manuf** - MAC address vendor lookup
- **NetworkX** - network activity graph
- **Matplotlib** - data visualisation
- **NumPy** - numerical processing
- Python standard library modules including `ipaddress`, `csv`, `datetime`, and `collections`

## Visualisations

Generated charts are in [`answer/image/`](answer/image/):

### Protocol distribution
![protocol_distribution.png](answer/image/protocol_distribution.png)

### Network activity graph
![network_intrusion.png](answer/image/network_intrusion.png)

### network diagram
[Network Diagram.png](<answer/evidence/Network Diagram.png>)

### Bytes and packets sent/received per IP
![packet_bytes_by_ip.png](answer/image/packet_bytes_by_ip.png)
[packet_connections_by_ip.png](answer/image/packet_connections_by_ip.png)

### Traffic over time, annotated with DNS responses and HTTP GET activity
![time_total_bytes_DNS_graph.png](answer/image/time_total_bytes_DNS_graph.png)
![time_total_bytes_GET_graph.png](answer/image/time_total_bytes_GET_graph.png)

### Share of data sent to the HP device
![source_ip_packet_size_percentage.png](answer/image/source_ip_packet_size_percentage.png)

### Ephemeral-port use and packet-size timing patterns
![time_vs_ephemeral_ports.png](answer/image/time_vs_ephemeral_ports.png)
![packet_size_over_time_per_ip.png](answer/image/packet_size_over_time_per_ip.png)


## Analysis files

- [`answer/answer.ipynb`](answer/answer.ipynb) - interactive analysis notebook
- [`answer/answer.py`](answer/answer.py) - analysis and visualisation script
- [`answer/requirements.txt`](answer/requirements.txt) - Python dependencies

The capture file is `coursework.pcap` in the project root. To install the listed dependencies, run `pip install -r answer/requirements.txt`.