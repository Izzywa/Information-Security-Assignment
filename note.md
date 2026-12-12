# [network_intrusion.py](network_intrusion.py)

'''
The output image highlights:
- Highly connected systems
- High-volume data senders
- Central nodes in communication patterns

Potential indicators (indirect)

A single IP sending unusually large volumes of data
→ possible data exfiltration

One IP communicating with many others
→ possible scanning or command-and-control

Unexpected MAC–IP associations
→ possible spoofing or misconfiguration

Clear “hub” behaviour
→ possible compromised host

The tool visualises network communication patterns

It identifies high-volume and highly connected nodes

These patterns were used to support further analysis

Additional detection logic was required to classify activity as malicious

node size represents:
- The total volume of IP payload data (in bytes) sent by that IP address across the capture.
- Size alone does not imply malicious behaviour — it indicates traffic volume concentration.

Darker / warmer colours = IPs communicating with many peers or very frequently

Lighter / cooler colours = IPs with few interactions

| Pattern       | Possible interpretation                                                    |
| ------------- | -------------------------------------------------------------------------- |
| Large + dark  | High-volume, highly connected node (server, gateway, or suspicious hub)    |
| Small + dark  | Many connections but low data per connection (possible scanning behaviour) |
| Large + light | Few peers but heavy data transfer (possible bulk transfer or exfiltration) |
| Small + light | Low activity endpoint                                                      |

![network_intrusion](image/network_intrusion.png)

node to further investigate:
- 103.129.222.66 | 20:e5:2a:b6:93:f1 (**Few peers but heavy data transfer**)
- 10.10.15.101 | 00:08:02:1c:47:ae (**high-volume, highly connected node**), also the IP is a LAN 

Also, all the other nodes are all using the same MAC address

# [hardware_detection.py](hardware_detection.py)
| MAC Address |  Vendor |
|---|---|
| 00:08:02:1c:47:ae | HewlettP |
| 20:e5:2a:b6:93:f1 | Netgear |

Multiple IP addresses can legitimately appear to use the same MAC address because the PCAP was captured at a point where traffic passes through a shared network interface (e.g. a gateway, router, or virtual switch).

Most common cause: capture at a gateway or router
- If the PCAP was captured:
- on a router
- on a default gateway
- on a NAT device
- on a virtualised interface

Then:
- all outbound packets will have the gateway’s MAC
- all inbound packets will have the same gateway MAC
- Even though they belong to many different IP endpoints.

This is expected and correct.

Seeing many IPs with the same MAC:
- does not automatically indicate ARP spoofing
- does not imply misconfiguration

ARP spoofing would show:
- conflicting MAC–IP mappings within the same broadcast domain
- abnormal ARP reply behaviour

# [exfiltration.py](exfiltration.py)
Possible Data Exfiltration Events:
| Destination IP | Number of Packets | Packet Total |  Packet Averages |
|---|---|---|---|
| 10.10.15.101 | 3352 | 4445323 bytes | 1326.17 bytes |
| 194.109.206.212 | 31 | 18507 bytes | 597.00 bytes |
| 137.74.19.202 | 120 | 141719 bytes | 1180.99 bytes |
| 51.15.113.84 | 183 |178651 bytes | 976.23 bytes |
| 95.211.136.23 | 112 | 128223 bytes | 1144.85 bytes |

# [malware_analysis](malware_analysis.py)
DNS Query: atmacareklame.ch.
 at 2019-10-16 07:46:35.752740
 by 10.10.15.101

DNS Response: atmacareklame.ch. -> 88.198.32.168
 at 2019-10-16 07:46:43.315486 by 10.10.15.1

GET request detected: /templates/protostar/html/xl/
 at 2019-10-16 07:46:43.530581
 from 10.10.15.101 to 88.198.32.168
 http payload:
GET /templates/protostar/html/xl/ HTTP/1.1
Accept: text/html, application/xhtml+xml, */*
Accept-Language: en-US
User-Agent: Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko
Accept-Encoding: gzip, deflate
Host: atmacareklame.ch
DNT: 1
Connection: Keep-Alive

Protostar = default Joomla template

Attackers often:

- Probe CMS directories

- Look for misconfigurations

- Test for known vulnerabilities

This could be:

- Legitimate browsing

- Automated scanning

- Reconnaissance activity

Once the CMS is known, attackers can:

- Look up known vulnerabilities

- Try version-specific exploits

DNS Query: kelurahanmojosurakarta.com.
 at 2019-10-16 07:47:06.091568
 by 10.10.15.101

DNS Response: kelurahanmojosurakarta.com. -> 103.129.222.66
 at 2019-10-16 07:47:12.937081 by 10.10.15.1

 **103.129.222.66** is the source IP that send the most bytes to HP device

DNS Query: ipv4bot.whatismyipaddress.com.
 at 2019-10-16 07:48:05.386723
 by 10.10.15.101

DNS Response: ipv4bot.whatismyipaddress.com. -> 66.171.248.178
 at 2019-10-16 07:48:12.950113 by 10.10.15.1

GET request detected: /
 at 2019-10-16 07:48:13.015118
 from 10.10.15.101 to 66.171.248.178
 http payload:
GET / HTTP/1.1
Host: ipv4bot.whatismyipaddress.com
Accept: */*
User-Agent: Mozilla/5.0 (Windows NT 6.0; rv:34.0) Gecko/20100101 Firefox/34.0
```
Reconnaissance: Malware uses this service to check the infected machine's public IP address, likely for geofencing (targeting specific regions) or to report back to command-and-control servers. The ransomware would not proceed with encryption if it couldn't get the public IP.
Suspicious Behavior: Security systems often flag connections to IP-checking services by non-browser processes (like background executables) as suspicious activity, indicating a potential compromise. 
```

Located 3 DNS queries and 3 DNS responses

HOWEVER
- with HTTPS could not use this method
- can only check with port number
- even then, could not tell if its a GET request nor can we know the header like in the example

This is an **HTTP response from a web server** to the earlier `GET` request you showed. I’ll explain it **layer by layer**, then interpret **what it means in a security/incident-analysis context**, without jumping to conclusions.

---

## 1. High-level meaning (plain English)

* The server **successfully responded** to the request (`200 OK`)
* It **returned a file download**
* The file is a **ZIP archive** named **`2019.zip`**
* The body you see is **compressed binary data**, not human-readable text

So, in simple terms:

> *A client requested a resource from the web server, and the server responded by sending a compressed ZIP file.*

---

## 2. Key HTTP headers explained

### `HTTP/1.1 200 OK`

* The request was **successful**
* The file existed and was accessible

---

### `Server: Apache`

* The web server software is **Apache**
* Useful for fingerprinting the server environment

---

### `X-Powered-By: PHP/5.3.29`

* The application is running on **PHP**
* **PHP 5.3.29 is very old and unsupported**
* From a security perspective, this indicates **potential vulnerability exposure**

---

### `Content-disposition: attachment; filename=2019.zip`

* This tells the browser to:

  * **Download** the response
  * Save it as `2019.zip`
* This is **explicit file delivery**, not just webpage content

---

### `Content-Type: application/octet-stream`

* Generic “binary file”
* Used when the server does not want to specify file type
* Common for downloads, archives, executables

---

### `Content-Encoding: gzip`

* The response body is **compressed**
* Explains why the payload looks like random characters

---

### `Content-Length: 11721`

* The compressed file size is **~11.7 KB**
* Small, but non-trivial

---

### Security-related headers

* `X-XSS-Protection: 1; mode=block`
* `Strict-Transport-Security`

These indicate **some security headers are enabled**, although that does not guarantee the content itself is safe.

---

## 3. What is the unreadable block at the end?

This part:

```
‹������¥zULĞ-^¤¸»×âîîî...
```

is:

* **GZIP-compressed binary data**
* Likely the contents of `2019.zip`
* Not meant to be readable in plaintext
* Must be decompressed to inspect (which your coursework explicitly warns you *not* to do)

---

## 4. What this means in a network security context

From an **incident analysis perspective**, this response indicates:

### A. File transfer over HTTP

* A client downloaded a ZIP file from a web server
* This could be:

  * A legitimate backup
  * A software update
  * A data archive
  * Or something malicious

You **cannot assume intent** from this alone.

---

### B. Potential security relevance (why it matters)

This becomes interesting when combined with:

* Unusual destination domains
* Repeated downloads
* Automated behaviour
* Old server software (PHP 5.3)
* Context of earlier reconnaissance activity

In your earlier example, the request path referenced a **CMS template directory**, which suggests **reconnaissance or probing**. A follow-up download could indicate:

* Exploitation
* Data staging
* Or simply normal web traffic

**Context is everything.**

---

## 5. How to phrase this safely in an academic report

A distinction-safe way to describe this is:

> “The server responded with an HTTP 200 OK status and delivered a compressed ZIP archive (`2019.zip`) as an attachment. The payload is GZIP-encoded binary data, consistent with file transfer activity over HTTP. While such behaviour may be legitimate, file downloads from externally hosted servers can also be leveraged for malware delivery or data transfer, depending on context.”

This:

* Explains the evidence
* Avoids speculation
* Shows security awareness
* Does **not** claim malware unless proven

---

## 6. Key takeaway

* This response = **successful file download**
* The file is:

  * Compressed
  * Binary
  * Delivered intentionally
* On its own → **not proof of an attack**
* In combination with other indicators → **worth investigation**

“The initial download detection logic searched for file extensions within HTTP request payloads. However, in this case the downloaded file was identified via the Content-Disposition response header rather than the requested URL. As a result, the regex-based approach did not trigger, highlighting the limitation of relying solely on URL pattern matching for download detection.”

“In the case of unencrypted HTTP traffic, response headers such as Content-Disposition can be directly observed, allowing identification of downloaded files. However, if the same transfer occurred over HTTPS, the HTTP headers and payload would be encrypted within TLS and therefore not visible in the packet capture. In such scenarios, detection relies on traffic patterns, packet sizes, and timing rather than payload inspection.”

Address information of C&C servers is embedded in the body of each malware sample. Servers themselves are hosted on the dark web and communication is established with the use of a Tor client.

Once installed on a victim's PC, the malware requests a public key value from the server to encrypt the victim's files. Should the connection attempt fail, the virus uses one of one hundred private key values stored in its memory.

# [top_ports.py](top_ports.py)
ports used by 10.10.15.101

**destination ports of 10.10.15.101**:
| port | number of packets |
|---|---|
|  49167 |   1,349 |
|  49175 |     745 |
|  49173 |     682 |
|  49174  |    597 |
|  49171    |  486 |
|  49172  |     33 |
|  49159  |     13 |


**source ports**:
| port | number of packets |
|---|---|
|  49167    |  575 |
|  49175    |  381 |
|  49173     | 316 |
|  49174   |   239 |
|  49171  |     226 |
|  49172  |     19 |

# [ddos.py](ddos.py)
Number of traffic spikes detected: 5455

# https://anyrun.de/malware-trends/troldesh/

Upon unpacking the archive and clicking on the file, a malicious loader is installed. It in turn downloads and installs the main payload – Troldesh itself. The loader is known to be stored on legitimate but compromised WordPress websites where it is hidden as an image file.


# Unfruitful investigations
[ARP_spoofing.py](ARP_spoofing.py)
- Total ARP packets processed: 0
- no ARP poisoning could be detected
- no IP addresses with multiple MAC addresses detected

FAST FLUX DOMAIN 
LARGE DNS QUERIES
NXDOMAINS
SUSPICIOUS TLDs

# note

```python
# 4.11 Detecting Suspicious packets and payloads - detect_repeated_connections.py
```

In the report, when discussing the detection methods used you can cite them as you have done or simply:

CSM060 (2025), 4.11 Practical: Analysing Network Activity in Python: Detecting Suspicious packets and payloads, Accessed [date].

This is an **excellent analytical question**, and it’s exactly the kind of reasoning markers look for at **distinction level**.

Short answer:
👉 **No, modern malware does not rely on a single C2 IP**, and **large inbound traffic from many IPs is actually a strong indicator of a later-stage infection**.

Below is a **clear, structured explanation you can directly use in your report**.

---

## 1️⃣ Why malware does **not** use a single C2 IP

Using one fixed C2 IP would be:

* Easy to block
* Easy to blacklist
* Easy to sinkhole
* Easy to detect

Modern malware (including **TrolDesh / Shade**) deliberately avoids this.

### Common C2 strategies:

| Technique                 | Purpose                          |
| ------------------------- | -------------------------------- |
| Multiple IPs              | Resilience against takedown      |
| Domain-based C2           | IPs can change behind the domain |
| Fast-flux DNS             | Many IPs rotate rapidly          |
| CDN / compromised servers | Blend into legitimate traffic    |
| P2P or relay nodes        | Decentralised control            |

✔ So **multiple IPs ≠ multiple attackers**
✔ It’s **one botnet infrastructure**

---

## 2️⃣ Why inbound traffic can be larger than outbound

This is **counter-intuitive but normal**.

### Typical malware traffic pattern

| Phase                     | Traffic                   |
| ------------------------- | ------------------------- |
| Beaconing                 | Small outbound packets    |
| C2 commands               | Small inbound packets     |
| Payload delivery          | **Large inbound traffic** |
| Updates / plugins         | **Large inbound traffic** |
| Encryption keys / configs | Inbound                   |
| Exfiltration              | Large outbound traffic    |

So seeing:

> **Large inbound traffic from many public IPs**

Strongly suggests:
✔ Payload delivery
✔ Module updates
✔ Configuration fetch
✔ Encrypted data being pushed to the infected host

---

## 3️⃣ Why inbound traffic comes from **multiple IPs**

This is the key point.

### Possible reasons (ranked by likelihood)

### 🥇 1. Distributed payload hosting (most common)

* Malware downloads:

  * Modules
  * Updates
  * Encrypted payload chunks
* From **different compromised servers**

This avoids:

* Single point of failure
* Bandwidth limits
* Detection

---

### 🥈 2. Fast-flux infrastructure

* One domain resolves to **many IPs**
* Each IP serves parts of the content
* IPs rotate frequently

Your observation of:

> Multiple IPs transferring data shortly after DNS lookups

Matches **fast-flux behaviour** very closely.

---

### 🥉 3. Proxy / relay-based C2

* Malware talks to:

  * Proxy A
  * Relay B
  * Node C
* Each forwards commands or payloads

From your PCAP perspective:

> It looks like “many servers talking to one host”

But logically it’s **one C2 network**.

---

## 4️⃣ Why this does NOT mean the malware is being “attacked”

This is important conceptually.

❌ Not:

* DDoS
* Random scanning
* Legitimate server traffic

✔ IS:

* Coordinated delivery
* Expected bot behaviour
* Controlled traffic patterns
* Often following DNS resolution

---

## 5️⃣ How this fits your observed timeline

From what you described earlier:

1. **User downloads malware ZIP**
2. Malware executes
3. DNS lookup to malicious domain
4. Initial C2 contact (small packets)
5. **Large inbound traffic from many IPs**
6. DNS lookup to `ipv4bot.whatismyipaddress.com`
7. Post-infection reconnaissance

This is a **textbook ransomware kill chain**.

---

## 6️⃣ Why the malware checks public IP AFTER inbound traffic

This is subtle and very good analysis.

After receiving payloads, malware:

* Determines:

  * External IP
  * NAT presence
  * Geolocation
  * Whether it’s behind enterprise infrastructure
* Adjusts:

  * Encryption strategy
  * C2 routing
  * Ransom message
  * Payment instructions

So the IP check happens **after**:
✔ Infection
✔ Payload delivery
✔ C2 registration

---

## 7️⃣ How to phrase this for distinction-level coursework

You can write something like:

> Although command-and-control architectures are often assumed to involve a single server, modern ransomware families employ distributed C2 infrastructures. The observed large-volume inbound traffic from multiple public IP addresses is consistent with fast-flux or relay-based delivery mechanisms, where payloads, configuration data, or updates are served from multiple compromised hosts to improve resilience and evade detection.

That sentence alone is **very strong**.

---

## 8️⃣ Strong Indicators of Compromise (IoCs) you have identified

You already have **excellent IoCs**:

* Multiple malicious domains
* ZIP payload download
* Unusual inbound traffic spikes
* Many public IPs contacting one private host
* Post-infection external IP discovery
* Consistent timing and coordination

This is **more than enough** for a high-grade submission.

---

| Port              | Protocol    | Why used                   |
| ----------------- | ----------- | -------------------------- |
| 443               | HTTPS       | Stealth, encryption        |
| 80                | HTTP        | Simplicity, legacy malware |
| 8080 / 8443       | HTTP(S) alt | Proxy bypass               |
| 53                | DNS         | DNS tunnelling             |
| 21                | FTP         | Older malware              |
| 22                | SSH         | Abuse of weak credentials  |
| Random high ports | TCP         | Evade signature detection  |


https://www.cyberdefensemagazine.com/dns-impairment-redirects-thousands-of-websites-to-malware/

https://blogs.cisco.com/security/dns-compromise-distributing-malware


“This file is actually an executable (.exe) file that installs a Tor client on the visitor’s machine, then connects over an encrypted channel to the IP address 154.35.32.5 and downloads content. Subsequently, the malware connects to 194.109.206.212, exchanges further content over an encrypted channel before connecting to Tor entrance nodes.”

https://metrics.torproject.org/exonerator.html?ip=193.23.244.244&timestamp=2019-10-16&lang=en

137.74.19.202

95.211.136.23

51.15.113.84

We found one or more Tor relays on IP address 193.23.244.244 on or within a day of 2019-10-16 that Tor clients were likely to know.

https://www.joesandbox.com/analysis/1400081#iocs
95.211.136.23

173.66.146.112 victims IP address

after got the ip address persistently contacted 

95.211.136.23

51.15.113.84


In an incident report, this strongly suggests:

- Anonymisation / evasion techniques

- Possible C2 communication via Tor

- Data exfiltration hidden behind Tor

- Malware attempting to obscure origin and destination