# hardware_detection.py
from scapy.all import rdpcap, Ether
from manuf import manuf

# Function to read and analyse MAC addresses to determine hardware information
def analyse_hardware_from_pcap(packets):
    
    # Create a manufacturer lookup instance
    mac_lookup = manuf.MacParser()
    
    # Set to store unique MAC addresses and their vendor names
    mac_info_set = set()

    # Iterate through the packets in the PCAP file
    for packet in packets:
        # We are interested in Ethernet frames, which contain MAC addresses
        if packet.haslayer(Ether):
            ether_layer = packet[Ether]
            src_mac = ether_layer.src
            dst_mac = ether_layer.dst

            # Lookup manufacturer information for source MAC
            src_vendor = mac_lookup.get_manuf(src_mac)
            if src_vendor:
                mac_info_set.add((src_mac, src_vendor))

            # Lookup manufacturer information for destination MAC
            dst_vendor = mac_lookup.get_manuf(dst_mac)
            if dst_vendor:
                mac_info_set.add((dst_mac, dst_vendor))
    
    # Print the detected MAC addresses and vendor information
    print("Detected Hardware Information:")
    for mac, vendor in mac_info_set:
        print(f"MAC Address: {mac}, Vendor: {vendor}")

if __name__ == "__main__":
    #filename = './PCAP_data/network.pcap'
    filename = 'coursework.pcap'
    packets = rdpcap(filename)    

    analyse_hardware_from_pcap(packets)