import streamlit as st
import sqlite3
import pandas as pd

st.set_page_config(page_title="IDPS Monitor", page_icon="🛡️", layout="wide")

st.title("🛡️ IDPS Real-Time Monitor")

conn = sqlite3.connect("idps_logs.db")

st.subheader("🚨 Active Alerts (Live Log)")
try:
    alerts_df = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 15", conn)
    st.dataframe(alerts_df, use_container_width=True)
except Exception as e:
    st.warning("No alerts found yet. Waiting for attacks...")

st.subheader("🌐 Network Devices Map")
try:
    devices_df = pd.read_sql_query("SELECT * FROM devices", conn)
    st.dataframe(devices_df, use_container_width=True)
except Exception as e:
    st.info("No devices registered yet.")

if st.button('🔄 Refresh Data'):
    st.rerun()