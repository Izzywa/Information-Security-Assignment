# detect_ddos.py
from pathlib import Path
from scapy.all import rdpcap

def detect_ddos(pcap_file):
    time_intervals = []
    packets = rdpcap(pcap_file)
    
    previous_time = None
    
    for packet in packets:
        if previous_time is not None:
            time_intervals.append(packet.time - previous_time)
        previous_time = packet.time
        
    # compute average interval
    if len(time_intervals) > 0:
        average_interval = sum(time_intervals) / len(time_intervals)
    else:
        average_interval = 0.0

    # set a threshold for spikes
    if average_interval > 0:
      spike_threshold = average_interval / 2
    else:
      spike_threshold = 0.0

    # collect spikes using a plain for-loop
    spikes = []
    for interval in time_intervals:
        if interval < spike_threshold:
            spikes.append(interval)
    
    return len(spikes)

# Usage
BASE_DIR = Path(__file__).resolve().parent
filename = BASE_DIR / 'coursework.pcap'

spikes = detect_ddos(str(filename))
print(f"Number of traffic spikes detected: {spikes}")
