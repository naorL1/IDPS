import sqlite3
from datetime import datetime

class IDPSDatabase:
    def __init__(self, db_name="idps_logs.db"):
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.create_tables()

    def create_tables(self):
        cursor = self.conn.cursor()
        cursor.execute('''CREATE TABLE IF NOT EXISTS devices 
            (mac_address TEXT PRIMARY KEY, ip_address TEXT, hostname TEXT, 
             vendor TEXT, first_seen TEXT, last_seen TEXT, status TEXT)''')
        
        cursor.execute('''CREATE TABLE IF NOT EXISTS alerts 
            (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, 
             source_address TEXT, event_type TEXT, risk_level TEXT, 
             confidence_score INTEGER, evidence_id TEXT)''')
        self.conn.commit()

    def log_alert(self, src, event_type, risk, confidence):
        cursor = self.conn.cursor()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("INSERT INTO alerts (timestamp, source_address, event_type, risk_level, confidence_score) VALUES (?, ?, ?, ?, ?)",
                       (timestamp, src, event_type, risk, confidence))
        self.conn.commit()
        # shomer et ha alert la masad netunim
        print(f"[DB] Saved to db! {event_type} from {src}")

    def get_all_alerts(self):
        cursor = self.conn.cursor()
        cursor.execute("SELECT id, timestamp, source_address, event_type, risk_level, confidence_score FROM alerts ORDER BY id DESC")
        return cursor.fetchall()