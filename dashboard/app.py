import glob
import json
import os

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="HybridShield", layout="wide")
st.title("HybridShield : alertes et blocages")
st_autorefresh(interval=5000, key="hybridshield_refresh")

# Journal par défaut (celui du responder en production)
LOG_PATH = os.environ.get("RESPONDER_LOG", "/var/log/hybridshield/responder.jsonl")
# Dossier optionnel contenant plusieurs journaux .jsonl (pour comparer des essais)
LOG_DIR = os.environ.get("RESPONDER_DIR", "")

COLS = ["ts", "ip", "label", "confidence", "source",
        "action", "reason", "error", "duration"]


def lister_journaux():
    fichiers = []
    if LOG_DIR:
        fichiers += sorted(glob.glob(os.path.join(LOG_DIR, "*.jsonl")))
    if os.path.exists(LOG_PATH) and LOG_PATH not in fichiers:
        fichiers.insert(0, LOG_PATH)
    return fichiers


def load_alerts(paths):
    rows = []
    for path in paths:
        nom = os.path.basename(path)
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue  # ligne en cours d'écriture
                d["journal"] = nom
                rows.append(d)
    df = pd.DataFrame(rows).reindex(columns=COLS + ["journal"])
    df["timestamp"] = (pd.to_datetime(df["ts"], unit="s", utc=True)
                       .dt.tz_convert("Africa/Tunis").dt.tz_localize(None))
    df = df.rename(columns={"ip": "src_ip", "label": "attack_type",
                            "confidence": "score"})
    df["attack_type"] = df["attack_type"].astype(object)
    # sid 1000005 : flood usurpé, journalisé sans label
    df.loc[df["action"] == "rate_limit_only", "attack_type"] = "DoS"
    df["action"] = df["action"].replace("block", "blocked")
    return df


# Jamais de données simulées : un journal introuvable ou illisible doit se voir
journaux = lister_journaux()
if not journaux:
    st.error(f"Aucun journal trouvé ({LOG_PATH}). Définis RESPONDER_LOG "
             "(un fichier) ou RESPONDER_DIR (un dossier) et lance l'app "
             "depuis la racine du dépôt.")
    st.stop()

TOUS = "Tous les journaux"
choix_journal = st.sidebar.selectbox(
    "Journal", [TOUS] + [os.path.basename(j) for j in journaux]
    if len(journaux) > 1 else [os.path.basename(j) for j in journaux])
if choix_journal == TOUS:
    a_lire = journaux
else:
    a_lire = [j for j in journaux if os.path.basename(j) == choix_journal]

try:
    df = load_alerts(a_lire)
except (OSError, ValueError) as e:
    st.error(f"Journal illisible : {e}")
    st.stop()

st.caption("Journal(s) lu(s) : " + ", ".join(os.path.basename(j) for j in a_lire))
if len(a_lire) > 1:
    st.warning("Plusieurs journaux sont mélangés : les compteurs additionnent "
               "plusieurs essais. Choisis un journal pour une capture de rapport.")

erreurs = df[df["action"] == "error"]
if not erreurs.empty:
    st.error(f"{len(erreurs)} erreur(s) du système, la dernière : "
             f"{erreurs.iloc[-1]['error']}")

# start, sensor_start, skip_spoofable, error : pas des attaques
df = df.dropna(subset=["attack_type"])
if df.empty:
    st.info("Aucune attaque dans le journal.")
    st.stop()

# Filtre par type d'attaque
types = sorted(df["attack_type"].unique())
choix = st.sidebar.multiselect("Type d'attaque", types, default=types)
df = df[df["attack_type"].isin(choix)]

# Blocages : la fin est calculée (le journal n'a pas de ligne d'expiration)
blocs = df[df["action"] == "blocked"].copy()
blocs["fin_blocage"] = blocs["timestamp"] + pd.to_timedelta(blocs["duration"], unit="s")
blocs["actif"] = blocs["fin_blocage"] > pd.Timestamp.now()

# Indicateurs
c1, c2, c3, c4 = st.columns(4)
c1.metric("Événements", len(df))
c2.metric("IP bloquées", blocs["src_ip"].nunique())
c3.metric("Blocages actifs", int(blocs["actif"].sum()))
c4.metric("Types d'attaque", df["attack_type"].nunique())

st.subheader("Alertes par type")
st.bar_chart(df["attack_type"].value_counts())

st.subheader("Alertes dans le temps")
st.line_chart(df.set_index("timestamp").resample("1min").size())

st.subheader("Dernières alertes")
st.dataframe(
    df.sort_values("timestamp", ascending=False)
      [["timestamp", "action", "src_ip", "attack_type", "score", "source", "reason"]]
      .head(200),
    use_container_width=True,
)

st.subheader("IP bloquées")
st.dataframe(
    blocs.sort_values("timestamp", ascending=False)
         [["src_ip", "attack_type", "timestamp", "duration", "fin_blocage", "actif"]],
    use_container_width=True,
)