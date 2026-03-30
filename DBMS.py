import ipaddress
import random
import mysql.connector
import pandas as pd
import streamlit as st
import plotly.express as px
from dataclasses import dataclass
from datetime import datetime

# ---------------------------------------------------------------------------
# 1. Configuration (EXACTLY AS PER YOUR SYSTEM)
# ---------------------------------------------------------------------------
DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "Xyz@1234",
    "database": "AegisDefense",
    "port": 3306,
}

ROLE_SUPER_ADMIN = "super_admin"
ROLE_SECURITY_ANALYST = "security_analyst"
ROLE_NETWORK_SENSOR = "network_sensor"

DEMO_USERS = {
    "superadmin": {"password": "SuperAdmin!123", "role": ROLE_SUPER_ADMIN},
    "analyst": {"password": "Analyst!123", "role": ROLE_SECURITY_ANALYST},
    "sensor": {"password": "Sensor!123", "role": ROLE_NETWORK_SENSOR},
}

# ---------------------------------------------------------------------------
# 2. Database & Session Management
# ---------------------------------------------------------------------------
@dataclass
class MySQLConnectionManager:
    host: str
    user: str
    password: str
    database: str
    port: int = 3306

    def __post_init__(self):
        self._conn = mysql.connector.connect(**DB_CONFIG, autocommit=False)

    @property
    def connection(self):
        if not self._conn.is_connected():
            self._conn.reconnect(attempts=3, delay=2)
        return self._conn

@st.cache_resource(show_spinner=False)
def get_connection_manager():
    try:
        return MySQLConnectionManager(**DB_CONFIG)
    except:
        return None

def execute_query(manager, query, params=None, fetch=False, dictionary=True):
    if not manager: return None
    conn = manager.connection
    cur = conn.cursor(dictionary=dictionary)
    try:
        cur.execute(query, params or ())
        res = cur.fetchall() if fetch else None
        conn.commit()
        return res
    except Exception as e:
        conn.rollback()
        st.error(f"SQL Error: {e}")
        return None
    finally:
        cur.close()

def write_audit(manager, action, details=""):
    query = "INSERT INTO Audit (username, action, details) VALUES (%s, %s, %s)"
    execute_query(manager, query, (st.session_state.username, action, details))

# ---------------------------------------------------------------------------
# 3. Professional UI Theme
# ---------------------------------------------------------------------------
def inject_theme():
    st.markdown("""
    <style>
        /* 1. Main Background: Deep Reddish Orange */
        .stApp { 
            background-color: #4a1a05; /* Deep Burnt Orange */
            color: #ffffff; 
        }

        /* 2. Sidebar: Slightly darker shade for contrast */
        [data-testid="stSidebar"] { 
            background-color: #2d0f03 !important; 
            border-right: 1px solid #ff5733 !important; 
        }

        /* 3. Metric Cards: Semi-transparent orange glow */
        [data-testid="stMetric"] { 
            background-color: rgba(255, 69, 0, 0.1) !important; 
            border: 1px solid #ff4500 !important; 
            border-radius: 10px; 
            padding: 15px !important; 
        }

        /* 4. Headers: Bright Orange-Red */
        h1, h2, h3 { 
            color: #ff5733 !important; 
            text-shadow: 0 0 10px rgba(255, 87, 51, 0.3); 
        }
        
        /* 5. Buttons: Matching the theme */
        .stButton>button { 
            background-color: #641e06; 
            border: 1px solid #ff4500; 
            color: white; 
        }
    </style>
    """, unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# 4. Data Helpers for Charts
# ---------------------------------------------------------------------------
def get_stats(manager):
    threats = execute_query(manager, "SELECT COUNT(*) as c FROM Incidents WHERE status != 'Closed'", fetch=True)
    assets = execute_query(manager, "SELECT COUNT(*) as c FROM Resources", fetch=True)
    logs = execute_query(manager, "SELECT status, COUNT(*) as c FROM Logs GROUP BY status", fetch=True)
    
    t_count = threats[0]['c'] if threats else 0
    a_count = assets[0]['c'] if assets else 0
    
    success = next((r['c'] for r in logs if r['status'] == 'Success'), 0) if logs else 0
    total = sum(r['c'] for r in logs) if logs else 0
    uptime = (success/total)*100 if total > 0 else 100.0
    
    return t_count, a_count, uptime

# ---------------------------------------------------------------------------
# 5. View Functions (Restoring Forms & Tables)
# ---------------------------------------------------------------------------

def render_dashboard(manager):
    st.title("🛰️ AEGIS Global Command")
    t, a, u = get_stats(manager)
    
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Active Threats", t, delta="-1", delta_color="inverse")
    c2.metric("Resources", a, delta="Stable")
    c3.metric("System Uptime", f"{u:.1f}%")
    c4.metric("Risk Level", "LOW" if t < 5 else "HIGH")

    st.divider()
    
    col_l, col_r = st.columns([2, 1])
    with col_l:
        st.subheader("📈 Threat Vector Frequency")
        df_time = pd.DataFrame({'T': range(10), 'Alerts': [random.randint(1, 10) for _ in range(10)]})
        st.plotly_chart(px.area(df_time, x='T', y='Alerts', template="plotly_dark", color_discrete_sequence=['#58a6ff']), use_container_width=True)
    
    with col_r:
        st.subheader("🎯 Distribution")
        df_cat = pd.DataFrame({'Cat': ['DDoS', 'SQLi', 'Malware'], 'Val': [4, 2, 3]})
        st.plotly_chart(px.pie(df_cat, values='Val', names='Cat', hole=.4, template="plotly_dark"), use_container_width=True)

def render_resources(manager):
    st.header("🖥️ Asset Inventory")
    with st.expander("➕ Register New Resource"):
        with st.form("res_form"):
            name = st.text_input("Name")
            ip = st.text_input("IP")
            type = st.selectbox("Type", ["Server", "Database", "Firewall"])
            if st.form_submit_button("Add Asset"):
                execute_query(manager, "INSERT INTO Resources (name, ip_address, resource_type) VALUES (%s, %s, %s)", (name, ip, type))
                write_audit(manager, "RESOURCE_ADDED", f"Added {name}")
                st.rerun()
    
    rows = execute_query(manager, "SELECT * FROM Resources", fetch=True)
    if rows: st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else: st.info("No assets found.")

def render_incidents(manager):
    st.header("⚠️ Incident Management")
    rows = execute_query(manager, "SELECT * FROM Incidents", fetch=True)
    if rows: 
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True)
        
        st.subheader("Update Status")
        selected = st.selectbox("Select ID", df['id'].tolist())
        status = st.selectbox("Status", ["Investigating", "Resolved", "Closed"])
        if st.button("Update"):
            execute_query(manager, "UPDATE Incidents SET status=%s WHERE id=%s", (status, selected))
            write_audit(manager, "INCIDENT_UPDATED", f"ID {selected} to {status}")
            st.rerun()
    else: st.info("System clear. No incidents logged.")

def render_audit(manager):
    st.header("🕵️ Forensic Audit Vault")
    rows = execute_query(manager, "SELECT * FROM Audit ORDER BY created_at DESC", fetch=True)
    if rows: st.dataframe(pd.DataFrame(rows), use_container_width=True)
    else: st.info("Audit log is currently empty.")

# ---------------------------------------------------------------------------
# 6. Main Orchestration
# ---------------------------------------------------------------------------
def main():
    inject_theme()
    if 'authenticated' not in st.session_state:
        st.session_state.update({'authenticated': False, 'username': None, 'role': None})
    
    manager = get_connection_manager()
    
    if not st.session_state.authenticated:
        st.title("🛡️ AEGIS LOGIN")
        with st.form("l"):
            u = st.text_input("Identity")
            p = st.text_input("Key", type="password")
            if st.form_submit_button("Verify"):
                user = DEMO_USERS.get(u)
                if user and user['password'] == p:
                    st.session_state.update({'authenticated': True, 'username': u, 'role': user['role']})
                    st.rerun()
        return

    # Sidebar
    st.sidebar.title(f"Operator: {st.session_state.username}")
    nav = ["Dashboard", "Resources", "Incidents", "Audit Vault"]
    if st.session_state.role != ROLE_SUPER_ADMIN: nav.remove("Audit Vault")
    
    page = st.sidebar.radio("Navigation", nav)
    
    # POWER FEATURE: Quick Seed for Viva
    if st.session_state.role == ROLE_SUPER_ADMIN:
        if st.sidebar.button("⚡ Quick-Seed Database (For Viva)"):
            execute_query(manager, "INSERT INTO Resources (name, ip_address, resource_type) VALUES ('Primary_DB', '192.168.1.1', 'Database')")
            execute_query(manager, "INSERT INTO Logs (resource_id, status, message) VALUES (1, 'Failed', 'Unauthorized Access')")
            execute_query(manager, "INSERT INTO Incidents (log_id, resource_id, severity, description) VALUES (LAST_INSERT_ID(), 1, 'Critical', 'DDoS Simulation')")
            write_audit(manager, "DB_SEEDED", "Automated sample data injection")
            st.sidebar.success("Database Seeded!")
            st.rerun()

    if st.sidebar.button("Logout"):
        st.session_state.authenticated = False
        st.rerun()

    if page == "Dashboard": render_dashboard(manager)
    elif page == "Resources": render_resources(manager)
    elif page == "Incidents": render_incidents(manager)
    elif page == "Audit Vault": render_audit(manager)

if __name__ == "__main__":
    main()
