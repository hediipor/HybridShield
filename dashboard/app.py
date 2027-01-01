import glob
import json
import os
from html import escape

import altair as alt
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="HybridShield", layout="wide")
st.title("Alertes et blocages")
st_autorefresh(interval=5000, key="hybridshield_refresh")

# Journal par défaut (celui du responder en production)
LOG_PATH = os.environ.get("RESPONDER_LOG", "/var/log/hybridshield/responder.jsonl")
# Dossier optionnel contenant plusieurs journaux .jsonl (pour comparer des essais)
LOG_DIR = os.environ.get("RESPONDER_DIR", "")

COLS = ["ts", "ip", "label", "confidence", "source",
        "action", "reason", "error", "duration", "sid", "count"]

NOMS = {"PortScan": "Scan de ports", "BruteForceSSH": "Brute force SSH", "DoS": "SYN Flood"}
COULEURS = {"Scan de ports": "#6FD3C3", "Brute force SSH": "#F2C14E", "SYN Flood": "#7E9CBB"}
ORANGE, BLEU, CLAIR = "#FF9466", "#7FB2FF", "#C9D6E2"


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
    df["attack_type"] = df["attack_type"].map(NOMS).fillna(df["attack_type"])
    df["n"] = df["count"].fillna(1).astype(int)  # une ligne de résumé du capteur vaut plusieurs alertes
    return df


def nombre(n):
    return f"{n:,}".replace(",", "\u202f")


def duree(s):
    return f"{s / 3600:g} h" if s >= 3600 else f"{s / 60:g} min"


def decision(l):
    """Une ligne du journal dite en clair."""
    if l["action"] == "blocked":
        return f"Bannie {duree(l['duration'])}"
    if l["action"] == "alert":
        return "Alerte" if pd.isna(l["count"]) else f"{nombre(l['n'])} alertes"
    return {"rate_limit_only": "Débit limité", "skip_whitelist": "Liste blanche, non bannie",
            "skip_spoofable": "Adresse falsifiable, non bannie", "error": "Erreur"}.get(l["action"], l["action"])


def adresses_bloquees(df):
    """Un bloc par ligne. Le responder ne rebannit jamais une adresse encore bannie :
    un nouveau bloc prouve donc que le précédent était levé."""
    b = df[df["action"] == "blocked"].sort_values("timestamp").copy()
    b["fin"] = b["timestamp"] + pd.to_timedelta(b["duration"], unit="s")
    suivant = b.groupby("src_ip")["timestamp"].shift(-1)
    b["leve"] = suivant < b["fin"]
    maintenant = pd.Timestamp.now("Africa/Tunis").tz_localize(None)
    b["reste"] = (b["fin"] - maintenant).dt.total_seconds().where(~b["leve"], 0).clip(lower=0)
    return b


def qui_a_vu_quoi(df):
    """Une ligne HTML par attaque : ce que chaque détecteur a vu, et la réponse."""
    lignes = []
    for nom, g in df.groupby("attack_type", sort=False):
        s, m = g[g["source"] == "suricata"], g[g["source"] == "ml"]
        vu_s = vu_m = "<span class='rien'>Aucune alerte</span>"
        if len(s):
            vu_s = "<b>Détecté</b>, règle " + ", ".join(str(int(x)) for x in s["sid"].dropna().unique())
        if len(m):
            n = m["n"].sum()
            vu_m = f"<b class='ml'>Détecté</b>, {nombre(n)} alerte{'s' if n > 1 else ''}"
            if m["score"].notna().any() and nom != "SYN Flood":
                vu_m += f", score {m['score'].max():.2f}".replace(".", ",")
        b = g[g["action"] == "blocked"]
        if len(b):
            rep = f"<b class='ban'>Bannie {duree(b.iloc[-1]['duration'])}</b>"
            rep += ", récidive" if b.iloc[-1]["duration"] > 600 else ""
        elif (g["action"] == "rate_limit_only").any():
            rep = "<b>Débit limité</b>, aucun bannissement"
        else:
            rep = "Alerte seulement"
        lignes.append(f"<tr><th style='color:{COULEURS.get(nom, CLAIR)}'>{escape(str(nom))}</th>"
                      f"<td>{vu_s}</td><td>{vu_m}</td><td>{rep}</td></tr>")
    return ("<table class='hs'><tr><th>Attaque</th><th>Suricata</th><th>Capteur ML</th><th>Décision</th></tr>"
            + "".join(lignes) + "</table>")


def barres(parts):
    return "<div class='barres'>" + "".join(f"<i style='flex:{p};background:{c}'></i>" for p, c in parts if p) + "</div>"


def carte(titre, valeur, barre, detail, classe=""):
    return (f"<div class='carte {classe}'><span>{titre}</span><strong>{valeur}</strong>"
            f"{barre}<small>{detail}</small></div>")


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

masquer = st.sidebar.toggle("Masquer les alertes de flood isolées", value=True)
if df.empty:
    st.info("Aucun type d'attaque sélectionné.")
    st.stop()

df = df.sort_values("timestamp")
blocs = adresses_bloquees(df)
actifs = blocs[blocs["reste"] > 0]
par_source = df.groupby("source")["n"].sum()
blocs_source = blocs["source"].value_counts()

st.html("""<style>
.stMainBlockContainer{padding-top:3rem}
.cartes{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}
.carte{background:#142B45;border-radius:12px;padding:18px 20px;display:flex;flex-direction:column;gap:10px}
.carte strong{font-size:46px;line-height:1;color:#F6F7F4;font-weight:600}
.carte small{font-size:14px;color:#C9D6E2}
.alerte{outline:2px solid #FF9466}.alerte strong{color:#FF9466}
.barres{display:flex;gap:4px;height:10px;margin-top:auto}.barres i{border-radius:3px}
.hs{width:100%;border-collapse:separate;border-spacing:0;background:#142B45;border-radius:12px;font-size:16px}
.hs th,.hs td{text-align:left;padding:12px 20px;border-bottom:1px solid #2B4765;width:25%}
.hs tr:first-child th{font-size:14px;color:#A9BCCD}.hs tr:last-child>*{border-bottom:none}
.hs b{color:#F6F7F4}.hs .ban{color:#FF9466}.hs .ml{color:#9CC4FF}.rien{color:#A9BCCD}
</style>""")

# Chiffres clés
presents = list(df["attack_type"].unique())
ml, suri = int(par_source.get("ml", 0)), int(par_source.get("suricata", 0))
bml, bsuri = int(blocs_source.get("ml", 0)), int(blocs_source.get("suricata", 0))
if actifs.empty:
    carte_ban = carte("Bannies maintenant", 0, barres([(1, "#2B4765")]), "Aucune adresse")
else:
    d = actifs.iloc[-1]
    part = d["reste"] / d["duration"]
    minutes = int(d["reste"] // 60)
    reste = f"{minutes // 60} h {minutes % 60:02d}" if minutes >= 60 else f"{minutes} min" if minutes >= 5 else f"{minutes} min {int(d['reste'] % 60):02d} s"
    carte_ban = carte("Bannies maintenant", actifs["src_ip"].nunique(),
                      barres([(part, ORANGE), (1 - part, "#2B4765")]),
                      f"{escape(d['src_ip'])}, encore {reste}", "alerte")
st.html("<div class='cartes'>"
        + carte("Types d'attaque", len(presents), barres([(1, COULEURS.get(t, CLAIR)) for t in presents]),
                escape(", ".join(map(str, presents))))
        + carte("Alertes", nombre(ml + suri), barres([(1 if ml else 0, BLEU), (1 if suri else 0, CLAIR)]),
                f"ML {nombre(ml)} · Suricata {nombre(suri)}")
        + carte("Blocages", len(blocs), barres([(bml, BLEU), (bsuri, CLAIR)]) if len(blocs) else barres([(1, "#2B4765")]),
                f"ML {bml} · Suricata {bsuri}")
        + carte_ban + "</div>")

couleur = alt.Color("attack_type:N", legend=None,
                    scale=alt.Scale(domain=presents, range=[COULEURS.get(t, CLAIR) for t in presents]))
g1, g2 = st.columns([3, 2])

with g1:
    etendue = (df["timestamp"].max() - df["timestamp"].min()).total_seconds()
    pas, dit = next(((p, d) for p, d in ((30, "30 s"), (60, "1 min"), (300, "5 min"), (900, "15 min"), (3600, "1 h"))
                     if etendue / p <= 60), (86400, "1 jour"))
    st.subheader("Activité dans le temps")
    st.caption(f"Lignes du journal par {dit} ; traits orange : blocages")
    t = df.assign(debut=df["timestamp"].dt.floor(f"{pas}s")).groupby(["debut", "attack_type"]).size().reset_index(name="lignes")
    t["fin"] = t["debut"] + pd.Timedelta(seconds=pas * 0.9)
    axe = alt.Axis(title=None, labelOverlap=True,
                   format="%H:%M:%S" if etendue < 900 else "%H:%M" if etendue < 86400 else "%d/%m %H:%M")
    histo = alt.Chart(t).mark_bar(orient="vertical").encode(
        x=alt.X("debut:T", axis=axe), x2="fin:T", y=alt.Y("lignes:Q", title=None, stack="zero", axis=alt.Axis(tickMinStep=1)),
        color=couleur, tooltip=[alt.Tooltip("debut:T", title="début", format="%H:%M:%S"),
                                alt.Tooltip("attack_type", title="attaque"), "lignes"])
    traits = alt.Chart(blocs.assign(texte=blocs["duration"].map(duree))[["timestamp", "src_ip", "texte"]]).mark_rule(
        color=ORANGE, strokeWidth=2).encode(
        x="timestamp:T", tooltip=[alt.Tooltip("timestamp:T", title="bannie à", format="%H:%M:%S"),
                                  alt.Tooltip("src_ip", title="adresse"), alt.Tooltip("texte", title="durée")])
    st.altair_chart((histo + traits).properties(height=260), width="stretch")

with g2:
    st.subheader("Alertes par attaque")
    st.caption("Échelle logarithmique (×10 par trait)")
    a = df.groupby("attack_type")["n"].sum().reset_index()
    a["texte"] = a["n"].map(nombre)
    a["un"] = 1
    base = alt.Chart(a).encode(
        y=alt.Y("attack_type:N", title=None, sort=presents, axis=alt.Axis(labelFontSize=14, labelLimit=160, ticks=False, domain=False)),
        color=couleur, tooltip=[alt.Tooltip("attack_type", title="attaque"), alt.Tooltip("texte", title="alertes")])
    # un axe log ne part pas de zéro : une tige et un point, jamais des barres
    x = alt.X("n:Q", title=None, scale=alt.Scale(type="log", domain=[1, 10 ** (len(str(a["n"].max())))]),
              axis=alt.Axis(values=[10 ** k for k in range(9)], labelOverlap=True,
                            labelExpr="replace(format(datum.value, ',d'), /,/g, ' ')"))
    st.altair_chart((base.mark_rule(strokeWidth=2).encode(x=x, x2="un")
                     + base.mark_circle(size=260, opacity=1, clip=False).encode(x=x)
                     + base.mark_text(dy=-20, fontSize=15, fontWeight="bold").encode(x=x, text="texte", color=alt.value("#F6F7F4")))
                    .properties(height=260), width="stretch")

st.subheader("Qui a vu quoi, et qu’a-t-on fait ?")
st.html(qui_a_vu_quoi(df))

st.subheader("Dernières alertes")
journal = df
isolees = (df["action"] == "alert") & (df["source"] == "ml") & (df["attack_type"] == "SYN Flood") & df["count"].isna()
if masquer and df["count"].notna().any():  # sans ligne de résumé, les masquer cacherait le flood
    journal = df[~isolees]
    st.caption(f"{nombre(len(journal))} lignes sur {nombre(len(df))} : {nombre(int(isolees.sum()))} alertes de flood isolées masquées")
journal = journal.iloc[::-1].head(200)
st.dataframe(
    pd.DataFrame({
        "Heure": journal["timestamp"], "Décision": journal.apply(decision, axis=1), "Attaque": journal["attack_type"],
        "Adresse": journal["src_ip"].fillna("usurpées"), "Score": journal["score"],
        "Source": journal["source"].map({"ml": "ML", "suricata": "Suricata"}), "Raison": journal["reason"]}),
    hide_index=True, width="stretch",
    column_config={"Heure": st.column_config.DatetimeColumn(format="DD/MM HH:mm:ss"),
                   "Score": st.column_config.NumberColumn(format="%.2f")})

st.subheader("Adresses bloquées")
if blocs.empty:
    st.info("Aucun blocage dans le journal.")
else:
    v = blocs.iloc[::-1]
    etat = ["Levée avant la fin" if l else "En cours" if r > 0 else "Terminée" for l, r in zip(v["leve"], v["reste"])]
    st.dataframe(
        pd.DataFrame({"Adresse": v["src_ip"], "Attaque": v["attack_type"], "Début": v["timestamp"],
                      "Durée": v["duration"].map(duree), "Fin prévue": v["fin"], "État": etat}),
        hide_index=True, width="stretch",
        column_config={c: st.column_config.DatetimeColumn(format="DD/MM HH:mm:ss") for c in ("Début", "Fin prévue")})
