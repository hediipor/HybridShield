import json
import os

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="HybridShield", layout="wide")
st_autorefresh(interval=5000, key="refresh")

LOG_PATH = os.environ.get(
    "RESPONDER_LOG",
    "idps/e2e/results_v2/hydra_t1_both_1/responder.jsonl",
)

COLS = ["ts", "action", "ip", "label", "confidence",
        "source", "reason", "sid", "duration"]


def charger_responder(path):
    lignes = []
    with open(path, encoding="utf-8") as f:
        for l in f:
            l = l.strip()
            if not l:
                continue
            try:
                lignes.append(json.loads(l))
            except json.JSONDecodeError:
                continue  # ligne en cours d'écriture
    df = pd.DataFrame(lignes).reindex(columns=COLS)
    df = df[df["action"].isin(["alert", "block"])].copy()
    df["timestamp"] = (pd.to_datetime(df["ts"], unit="s", utc=True)
                       .dt.tz_convert("Africa/Tunis").dt.tz_localize(None))
    df["attack_type"] = df["label"]
    blocs = df[df["action"] == "block"].copy()
    blocs["fin_blocage"] = blocs["timestamp"] + pd.to_timedelta(blocs["duration"], unit="s")
    blocs["actif"] = blocs["fin_blocage"] > pd.Timestamp.now()
    return df, blocs


st.title("HybridShield : alertes et blocages")
st.caption(f"Journal lu : {LOG_PATH}")

if not os.path.exists(LOG_PATH):
    st.error(f"Fichier introuvable : {LOG_PATH}. "
             "Lance l'app depuis la racine du dépôt ou définis RESPONDER_LOG.")
    st.stop()

try:
    df, blocs = charger_responder(LOG_PATH)
except Exception as e:
    st.error(f"Erreur de lecture du journal : {e}")
    st.stop()

if df.empty:
    st.info("Aucune alerte ni blocage dans le journal pour l'instant.")
    st.stop()

types = sorted(df["attack_type"].dropna().unique())
choix = st.sidebar.multiselect("Type d'attaque", types, default=types)
df_f = df[df["attack_type"].isin(choix)]
blocs_f = blocs[blocs["attack_type"].isin(choix)]

c1, c2, c3 = st.columns(3)
c1.metric("Alertes", int((df_f["action"] == "alert").sum()))
c2.metric("Blocages", len(blocs_f))
c3.metric("Blocages actifs", int(blocs_f["actif"].sum()))

st.subheader("Événements par type")
st.bar_chart(df_f["attack_type"].value_counts())

st.subheader("Événements dans le temps")
st.line_chart(df_f.set_index("timestamp").resample("1min").size())

st.subheader("Dernières alertes")
st.dataframe(
    df_f.sort_values("timestamp", ascending=False)
        [["timestamp", "action", "ip", "attack_type", "confidence", "source", "reason"]]
        .head(50),
    use_container_width=True,
)

st.subheader("IP bloquées")
st.dataframe(
    blocs_f.sort_values("timestamp", ascending=False)
        [["ip", "attack_type", "timestamp", "duration", "fin_blocage", "actif"]],
    use_container_width=True,
)