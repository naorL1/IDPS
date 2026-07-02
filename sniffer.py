from scapy.all import sniff, IP, ARP, DNS, DNSRR, TCP, UDP
import time

class NetworkSniffer:
    def __init__(self, queue):
        self.packet_queue = queue

    def packet_callback(self, packet):
        if IP in packet:
            sport = packet[TCP].sport if TCP in packet else (packet[UDP].sport if UDP in packet else '')
            dport = packet[TCP].dport if TCP in packet else (packet[UDP].dport if UDP in packet else '')
            metadata = {
                'src_ip': packet[IP].src,
                'dst_ip': packet[IP].dst,
                'sport': sport,
                'dport': dport,
                'src_mac': packet.src,
                'proto': packet[IP].sprintf('%IP.proto%').upper(),
                'size': len(packet),
                'time': time.strftime("%H:%M:%S"),
                'raw_packet': packet
            }
            
            if packet.haslayer(DNS) and packet.haslayer(DNSRR):
                try:
                    if packet[DNS].qd:
                        metadata['dns_qname'] = packet[DNS].qd.qname.decode('utf-8')
                    metadata['dns_rdata'] = packet[DNSRR].rdata
                    metadata['proto'] = 'DNS_RESP'
                except Exception:
                    pass

            if not self.packet_queue.full():
                self.packet_queue.put(metadata)
        elif ARP in packet:
            metadata = {
                'src_ip': packet.psrc,
                'dst_ip': packet.pdst,
                'sport': '',
                'dport': '',
                'src_mac': packet.hwsrc,
                'proto': "ARP",
                'size': len(packet),
                'time': time.strftime("%H:%M:%S"),
                'raw_packet': packet
            }
            if not self.packet_queue.full():
                self.packet_queue.put(metadata)

    def start_sniffing(self):
        print("[*] Sniffer shel ha project is starting...")
        sniff(prn=self.packet_callback, store=0)