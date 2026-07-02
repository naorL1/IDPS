import threading
import queue
import time
import tkinter as tk
from tkinter.scrolledtext import ScrolledText
import subprocess
import sys

from sniffer import NetworkSniffer
from analyzer import SecurityAnalyzer
from database import IDPSDatabase
from active_defense import ActiveDefender

db = IDPSDatabase()
packet_queue = queue.Queue(maxsize=2000)
analyzer = SecurityAnalyzer()
defender = ActiveDefender()

class IDPSGui:
    def __init__(self, root):
        self.root = root
        self.root.title("Magshimim Final Project - IDPS (Naor)")
        self.root.geometry("1050x700")
        
        self.root.configure(bg="black")
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        self.lbl_title = tk.Label(root, text="IDPS Project - By Naor", font=("Arial", 18, "bold"), bg="black", fg="green")
        self.lbl_title.pack(pady=10)
        
        # we don't need tabs, just one screen
        self.main_frame = tk.Frame(root, bg="black")
        self.main_frame.pack(expand=True, fill=tk.BOTH, padx=10, pady=5)
        
        self.subprocesses = []
        self.stats = {"packets": 0, "alerts": 0, "blocks": 0}
        self.is_sniffing = False
        
        self.setup_main_gui()
        self.start_system()

    def setup_main_gui(self):
        paned = tk.PanedWindow(self.main_frame, orient=tk.HORIZONTAL, bg="black", bd=0)
        paned.pack(expand=True, fill=tk.BOTH)
        
        left_panel = tk.Frame(paned, bg="gray10", width=300)
        right_panel = tk.Frame(paned, bg="black")
        paned.add(left_panel)
        paned.add(right_panel)
        
        tk.Label(left_panel, text="Live Statistics", font=("Arial", 14, "bold"), bg="gray10", fg="green").pack(pady=10)
        self.lbl_packets = tk.Label(left_panel, text="Packets Analyzed: 0", font=("Consolas", 12), bg="gray10", fg="white")
        self.lbl_packets.pack(anchor="w", padx=20, pady=5)
        self.lbl_alerts = tk.Label(left_panel, text="Active Alerts: 0", font=("Consolas", 12), bg="gray10", fg="yellow")
        self.lbl_alerts.pack(anchor="w", padx=20, pady=5)
        self.lbl_blocks = tk.Label(left_panel, text="Blocked IPs: 0", font=("Consolas", 12), bg="gray10", fg="red")
        self.lbl_blocks.pack(anchor="w", padx=20, pady=5)
        
        tk.Label(left_panel, text="Main Controls", font=("Arial", 12, "bold"), bg="gray10", fg="green").pack(pady=(20, 5))
        
        self.btn_toggle_sniff = tk.Button(left_panel, text="START Sniffer", bg="green", fg="black", font=("Arial", 12, "bold"), width=20, command=self.toggle_sniffing)
        self.btn_toggle_sniff.pack(pady=10)
        
        tk.Label(left_panel, text="Attacks (Testing)", font=("Arial", 12, "bold"), bg="gray10", fg="green").pack(pady=(20, 5))
        self.btn_arp = tk.Button(left_panel, text="Test ARP Spoofing", bg="darkred", fg="white", font=("Arial", 10, "bold"), width=20, command=self.start_arp_attack)
        self.btn_arp.pack(pady=5)
        self.btn_dns = tk.Button(left_panel, text="Test DNS Poisoning", bg="darkred", fg="white", font=("Arial", 10, "bold"), width=20, command=self.start_dns_attack)
        self.btn_dns.pack(pady=5)
        self.btn_stop = tk.Button(left_panel, text="Stop Attacks", bg="gray20", fg="white", font=("Arial", 10, "bold"), width=20, command=self.stop_attacks, state=tk.DISABLED)
        self.btn_stop.pack(pady=5)
        
        tk.Label(right_panel, text="Terminal Output", font=("Arial", 12, "bold"), bg="black", fg="green").pack(pady=(5, 0), anchor="w", padx=15)
        self.log_text = ScrolledText(right_panel, bg="black", fg="green", font=("Consolas", 10), insertbackground="green")
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        self.log_text.tag_config('ALERT', foreground='red')
        self.log_text.tag_config('BLOCK', foreground='white', background='red')
        self.log_text.tag_config('INFO', foreground='gray')
        self.log_text.tag_config('OK', foreground='green')

    # no more db tab, we still save it behind the scenes for the project check

    def update_stats(self, p_type):
        self.stats["packets"] += 1
        if p_type == "ALERT":
            self.stats["alerts"] += 1
        elif p_type == "BLOCK":
            self.stats["blocks"] += 1
            
        self.lbl_packets.config(text=f"Packets Analyzed: {self.stats['packets']}")
        self.lbl_alerts.config(text=f"Active Alerts: {self.stats['alerts']}")
        self.lbl_blocks.config(text=f"Blocked IPs: {self.stats['blocks']}")

    def toggle_sniffing(self):
        self.is_sniffing = not self.is_sniffing
        if self.is_sniffing:
            self.btn_toggle_sniff.config(text="[ PAUSE ] Traffic Monitor", bg="#888800")
            
            ascii_art = r"""
  ___  ____  ____  ____ 
 |_ _||  _ \|  _ \/ ___|
  | | | | | | |_) \___ \
  | | | |_| |  __/ ___) |
 |___||____/|_|   |____/ 

  _   _    _    ___  ____   _     _____ __     __ ___ 
 | \ | |  / \  / _ \|  _ \ | |   | ____|\ \   / /|_ _|
 |  \| | / _ \| | | | |_) || |   |  _|   \ \ / /  | | 
 | |\  |/ ___ \ |_| |  _ < | |___| |___   \ V /   | | 
 |_| \_/_/   \_\___/|_| \_\|_____|_____|   \_/   |___|
            """
            
            self.log_message("\n========================================================", "INFO")
            self.log_message(ascii_art, "OK")
            self.log_message("[*] Starting the sniffer...", "INFO")
            self.root.update(); time.sleep(0.2)
            self.log_message("[*] Loading rules...", "INFO")
            self.root.update(); time.sleep(0.2)
            self.log_message("[*] System is Online!", "OK")
            self.log_message("========================================================\n", "INFO")
        else:
            self.btn_toggle_sniff.config(text="START Sniffer", bg="green")
            self.log_message("\n[*] Sniffer is PAUSED.\n", "INFO")
    def start_system(self):
        t1 = threading.Thread(target=analyzer_worker, args=(self,), daemon=True)
        t1.start()
        sniffer = NetworkSniffer(packet_queue)
        t2 = threading.Thread(target=sniffer.start_sniffing, daemon=True)
        t2.start()

    def start_arp_attack(self):
        self.log_message("[*] Launching ARP Spoofing attacker script in background...", "ALERT")
        p = subprocess.Popen([sys.executable, "attacker.py"])
        self.subprocesses.append(p)
        self.btn_stop.config(state=tk.NORMAL)

    def start_dns_attack(self):
        self.log_message("[*] Launching DNS Poisoning attacker script in background...", "ALERT")
        p = subprocess.Popen([sys.executable, "dns_attacker.py"])
        self.subprocesses.append(p)
        self.btn_stop.config(state=tk.NORMAL)

    def stop_attacks(self):
        for p in self.subprocesses:
            try: p.terminate()
            except: pass
        self.subprocesses.clear()
        self.log_message("[*] All attack simulations stopped.", "INFO")
        self.btn_stop.config(state=tk.DISABLED)

    def on_closing(self):
        self.stop_attacks()
        self.root.destroy()

    def log_message(self, msg, tag="INFO"):
        self.root.after(0, self._insert_log, msg, tag)
        
    def _insert_log(self, msg, tag):
        self.log_text.insert(tk.END, msg + "\n", tag)
        self.log_text.see(tk.END)
        self.update_stats(tag)

def analyzer_worker(gui):
    # gui.log_message("--- IDPS SYSTEM STARTING ---", "INFO")
    gui.log_message("[*] Analyzer thread is up. waiting for user to start...", "INFO")
    try:
        while True:
            if not gui.is_sniffing:
                # Flush the queue so it doesn't build up a massive backlog while paused
                while not packet_queue.empty():
                    packet_queue.get_nowait()
                time.sleep(0.1)
                continue

            if not packet_queue.empty():
                pkt = packet_queue.get()
                result, msg = analyzer.check_arp_spoofing(pkt)
                if not result:
                    result, msg = analyzer.check_dns_poisoning(pkt)
                
                if result == "ALERT":
                    log_str = f"[{pkt['time']}] !! ALERT !! {msg} | SRC_IP: {pkt['src_ip']}"
                    gui.log_message(log_str, "ALERT")
                    db.log_alert(pkt['src_ip'], "ALERT", "HIGH", 85)
                    defender.save_evidence(pkt['raw_packet'])
                elif result == "BLOCK":
                    gui.log_message("\n" + "="*80, "BLOCK")
                    gui.log_message(f"[{pkt['time']}] $$$ DROPPING PACKET $$$ {msg}", "BLOCK")
                    
                    defender.save_evidence(pkt['raw_packet'])
                    fw_ok, fw_msg = defender.block_ip_firewall(pkt['src_ip'])
                    gui.log_message(f"  --> {fw_msg}", "BLOCK")
                    
                    # If it's an ARP attack, trigger Anti-ARP mitigation
                    # hamadrich amar lishmor et ha mac haamiti
                    if "isolated" in msg or "intruder" in msg:
                        real_mac = analyzer.arp_table.get(pkt['src_ip'])
                        if real_mac:
                            arp_ok, arp_msg = defender.mitigate_arp_poisoning(pkt['src_ip'], real_mac)
                            gui.log_message(f"  --> [ANTI-ARP] {arp_msg}", "BLOCK")
                            
                    gui.log_message("="*80 + "\n", "BLOCK")
                    db.log_alert(pkt['src_ip'], "MITIGATION", "CRITICAL", 100)
                elif result == "IGNORE":
                    pass
                else:
                    sport = f":{pkt.get('sport')}" if pkt.get('sport') else ""
                    dport = f":{pkt.get('dport')}" if pkt.get('dport') else ""
                    src_full = f"{pkt['src_ip']}{sport}"
                    dst_full = f"{pkt['dst_ip']}{dport}"
                    log_str = f"[{pkt['time']}] SRC: {src_full:<21} -> DST: {dst_full:<21} | PRT: {pkt['proto']:<4} | LEN: {pkt['size']:<4}B | [ALLOWED]"
                    gui.log_message(log_str, "INFO")
            time.sleep(0.01)
    except Exception as e:
        gui.log_message(f"[!] Analyzer error: {e}", "ALERT")

if __name__ == "__main__":
    root = tk.Tk()
    app = IDPSGui(root)
    root.mainloop()