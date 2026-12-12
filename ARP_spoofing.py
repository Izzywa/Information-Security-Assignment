from scapy.all import ARP, rdpcap, IP, Ether
from collections import defaultdict

# ARP table to store observed IP-MAC pairs
arp_table = defaultdict(lambda: None)

def detect_arp_spoof(packet):
    # We are only interested in ARP responses (is-at responses)
    '''
    ARP packets have an 'op'(operation) field that indicates the type of ARP message.
    op == 1 - ARP request(who-has)
    op == 2 - ARP reply(is-at)
    
    in ARP terminology, 'is-at' comes from the idea that the sender is saying "IP address X is at MAC address Y".
    '''
    if packet.haslayer(ARP) and packet[ARP].op == 2:  # ARP reply (op=2)
        ip = packet[ARP].psrc  # Source IP address
        mac = packet[ARP].hwsrc  # Source MAC address

        # Check if we have already seen this IP address with a different MAC
        if arp_table[ip] is None:
            # No entry for this IP, store it
            arp_table[ip] = mac
            print(f"ARP Entry: {ip} -> {mac}")
        elif arp_table[ip] != mac:
            # MAC address has changed for this IP -> possible ARP spoofing!
            print(f"Possible ARP Spoofing Detected!")
            print(f"{ip} is being claimed by {mac} (previously {arp_table[ip]})")
        return True
    
def detect_mac_change(packets):
    ip_mac_map = defaultdict(set)
    for packet in packets:
        if packet.haslayer(IP):
            ip = packet[IP].src
            mac = packet[Ether].src
            ip_mac_map[ip].add(mac)
    return {
        ip: macs for ip, macs in ip_mac_map.items() if len(macs) > 1
    }
        

if __name__ == "__main__":
    packets = rdpcap('coursework.pcap')
    counter_ARP = 0

    print("Starting ARP Spoofing Detection...\n")
    for packet in packets:
        if detect_arp_spoof(packet):
            counter_ARP += 1

    print(f"\nTotal ARP packets processed: {counter_ARP}")
    
    mac_changes = detect_mac_change(packets)
    if mac_changes:
        print("\nDetected IP addresses with multiple MAC addresses (possible ARP spoofing):")
        for ip, macs in mac_changes.items():
            print(f"IP Address: {ip} has MAC addresses: {', '.join(macs)}")
    else:
        print("\nNo IP addresses with multiple MAC addresses detected.")