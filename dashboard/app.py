import os
import random
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

# Configuration de la page (doit être la première commande Streamlit)
st.set_page_config(page_title="HybridShield", layout="wide")

# Titre
st.title("HybridShield : alertes et blocages")

# Rafraîchissement automatique toutes les 5 secondes
st_autorefresh(
    interval=5000,
    key="hybridshield_refresh"
)

# Chemin du journal réel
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
    if not os.path.exists(LOG_PATH) or os.path.getsize(LOG_PATH) == 0:
        return fake_alerts(), True

    try:
        df = pd.read_csv(LOG_PATH, parse_dates=["timestamp"])

        if df.empty:
            return fake_alerts(), True

        required_columns = [
            "timestamp",
            "src_ip",
            "attack_type",
            "score",
            "source",
            "action"
        ]

        missing = [col for col in required_columns if col not in df.columns]

        if missing:
            st.warning(f"Colonnes manquantes : {missing}")
            return fake_alerts(), True

        return df, False

    except (pd.errors.EmptyDataError, pd.errors.ParserError, ValueError) as e:
        st.warning(f"Erreur de lecture du journal : {e}")
        return fake_alerts(), True


# Chargement des alertes
df, simulated = load_alerts()

if simulated:
    st.warning("Données simulées : le journal réel n'existe pas encore.")

# Filtre par type d'attaque
types = sorted(df["attack_type"].unique())
choix = st.sidebar.multiselect("Type d'attaque", types, default=types)
df = df[df["attack_type"].isin(choix)]

# Indicateurs
c1, c2, c3 = st.columns(3)

c1.metric("Alertes", len(df))
c2.metric("IP bloquées", df[df["action"] == "blocked"]["src_ip"].nunique())
c3.metric("Types d'attaque", df["attack_type"].nunique())

# Graphique des attaques
st.subheader("Alertes par type")
st.bar_chart(df["attack_type"].value_counts())

# Évolution temporelle
st.subheader("Alertes dans le temps")
par_heure = df.set_index("timestamp").resample("30min").size()
st.line_chart(par_heure)

# Dernières alertes
st.subheader("Dernières alertes")
st.dataframe(
    df.sort_values("timestamp", ascending=False),
    use_container_width=True
)

# IP bloquées
st.subheader("IP bloquées")
st.dataframe(
    df[df["action"] == "blocked"][
        ["timestamp", "src_ip", "attack_type"]
    ],
    use_container_width=True
)
