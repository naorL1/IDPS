from scapy.all import Ether, IP, UDP, sendp
import time

def simulate_attack():
    fake_ip = "34.0.95.146" 
    initial_mac = "11:22:33:44:55:66"
    fake_mac = "aa:bb:cc:dd:ee:ff"
    
    print(f"[*] Setting up normal IP {fake_ip} with MAC {initial_mac} (bdika roshonit)...")
    
    try:
        # Send an initial packet to register the IP with the baseline MAC
        initial_packet = Ether(src=initial_mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=fake_ip, dst="192.168.1.252") / UDP(dport=80) / "NORMAL_PAYLOAD"
        sendp(initial_packet, verbose=False)
        time.sleep(1)
        
        print(f"[*] Attacking!! IP {fake_ip} and fake MAC {fake_mac}...")
        while True:
            packet = Ether(src=fake_mac, dst="ff:ff:ff:ff:ff:ff") / IP(src=fake_ip, dst="192.168.1.252") / UDP(dport=80) / "ATTACK_PAYLOAD"
            
            sendp(packet, verbose=False)
            print(f"Sent spoofed packet: {fake_ip} -> {fake_mac}")
            
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Attack simulation stopped.")

if __name__ == "__main__":
    simulate_attack()