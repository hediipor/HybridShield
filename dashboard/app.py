import os
import random
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

# Une seule ligne à changer quand Hedi aura son fichier
LOG_PATH = "logs/alerts.csv"


def fake_alerts(n=60):
    types = ["PortScan", "BruteForceSSH", "DoS"]
    now = datetime.now()
    rows = []
    for i in range(n):
        rows.append({
            "timestamp": now - timedelta(minutes=i * 3),
            "src_ip": f"192.168.122.{random.randint(2, 20)}",
            "attack_type": random.choice(types),
            "score": round(random.uniform(0.7, 1.0), 2),
            "source": random.choice(["suricata", "ml"]),
            "action": random.choice(["alert", "blocked"]),
        })
    return pd.DataFrame(rows)


def load_alerts():
    if os.path.exists(LOG_PATH):
        return pd.read_csv(LOG_PATH, parse_dates=["timestamp"]), False
    return fake_alerts(), True


st.set_page_config(page_title="HybridShield", layout="wide")
st.title("HybridShield : alertes et blocages")

df, simulated = load_alerts()
if simulated:
    st.warning("Données simulées : le journal réel n'existe pas encore.")

# Filtre par type d'attaque
types = sorted(df["attack_type"].unique())
choix = st.sidebar.multiselect("Type d'attaque", types, default=types)
df = df[df["attack_type"].isin(choix)]

c1, c2, c3 = st.columns(3)
c1.metric("Alertes", len(df))
c2.metric("IP bloquées", df[df["action"] == "blocked"]["src_ip"].nunique())
c3.metric("Types d'attaque", df["attack_type"].nunique())

st.subheader("Alertes par type")
st.bar_chart(df["attack_type"].value_counts())

st.subheader("Alertes dans le temps")
par_heure = df.set_index("timestamp").resample("30min").size()
st.line_chart(par_heure)

st.subheader("Dernières alertes")
st.dataframe(df.sort_values("timestamp", ascending=False), use_container_width=True)

st.subheader("IP bloquées")
st.dataframe(df[df["action"] == "blocked"][["timestamp", "src_ip", "attack_type"]],
             use_container_width=True)