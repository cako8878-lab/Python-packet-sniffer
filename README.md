# Minimal Packet Sniffer

A lightweight CLI packet sniffer built with Python and Scapy for monitoring IP/TCP/UDP traffic in real time and saving a brief log.

## Usage
```bash
py -3.14 -m pip install scapy
py -3.14 sniffer.py -c 10

Optional flags:
* -i — network interface name
* -c — number of packets to capture (default: 20)
* -f — BPF filter (e.g. -f "tcp port 443")
* -o — path to a log file

Sample output:
 TCP 192.168.1.95:41746 -> :443 -> 57.145.27.32 len=124
 TCP 57.145.27.32:443 -> :41746 -> 192.168.1.95 len=60
 TCP 172.67.72.108:443 -> :55264 -> 192.168.1.95 len=79
 UDP 192.168.1.95:60974 -> :1900 -> 239.255.255.250 len=217

Limitations
* Does not perform deep application-layer inspection (TLS payloads remain encrypted).
* Requires administrator/root privileges and a packet capture driver (Npcap on Windows).
* For use only on authorized networks or lab environments.
