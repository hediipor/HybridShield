"""HybridShield : flux de cicflowmeter (Python) -> entrée du modèle (format CIC-IDS2017 version 2021).

Même conversion que l'étape 6 du notebook 03 (dataset du labo), pour que le capteur temps réel
donne au modèle exactement ce qu'il a vu à l'entraînement :
  1. noms de colonnes cicflowmeter -> CIC-IDS2017 2021 ;
  2. durées, IAT, actif/inactif : secondes -> microsecondes ;
  3. fenêtre TCP non observée = -1 (non TCP, ou aucun paquet retour) ;
  4. +Infinity -> plafonds du notebook 02, NaN et -Infinity -> 0, temps négatifs -> 0.

Usage côté capteur :
    from dataset.feature_mapping import to_model_frame
    X = to_model_frame(df_cicflowmeter, features_order)   # features_order : models/features.json
    proba = pipeline.predict_proba(X)
"""
import numpy as np
import pandas as pd

# colonne cicflowmeter Python -> nom CIC-IDS2017 version 2021 (Engelen et al.)
RENAME = {
    "dst_port": "Dst Port", "protocol": "Protocol", "flow_duration": "Flow Duration",
    "tot_fwd_pkts": "Total Fwd Packet", "tot_bwd_pkts": "Total Bwd packets",
    "totlen_fwd_pkts": "Total Length of Fwd Packet", "totlen_bwd_pkts": "Total Length of Bwd Packet",
    "fwd_pkt_len_max": "Fwd Packet Length Max", "fwd_pkt_len_min": "Fwd Packet Length Min",
    "fwd_pkt_len_mean": "Fwd Packet Length Mean", "fwd_pkt_len_std": "Fwd Packet Length Std",
    "bwd_pkt_len_max": "Bwd Packet Length Max", "bwd_pkt_len_min": "Bwd Packet Length Min",
    "bwd_pkt_len_mean": "Bwd Packet Length Mean", "bwd_pkt_len_std": "Bwd Packet Length Std",
    "flow_byts_s": "Flow Bytes/s", "flow_pkts_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean", "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max", "flow_iat_min": "Flow IAT Min",
    "fwd_iat_tot": "Fwd IAT Total", "fwd_iat_mean": "Fwd IAT Mean", "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max", "fwd_iat_min": "Fwd IAT Min",
    "bwd_iat_tot": "Bwd IAT Total", "bwd_iat_mean": "Bwd IAT Mean", "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max", "bwd_iat_min": "Bwd IAT Min",
    "fwd_psh_flags": "Fwd PSH Flags", "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags", "bwd_urg_flags": "Bwd URG Flags",
    "fwd_header_len": "Fwd Header Length", "bwd_header_len": "Bwd Header Length",
    "fwd_pkts_s": "Fwd Packets/s", "bwd_pkts_s": "Bwd Packets/s",
    "pkt_len_min": "Packet Length Min", "pkt_len_max": "Packet Length Max",
    "pkt_len_mean": "Packet Length Mean", "pkt_len_std": "Packet Length Std",
    "pkt_len_var": "Packet Length Variance",
    "fin_flag_cnt": "FIN Flag Count", "syn_flag_cnt": "SYN Flag Count", "rst_flag_cnt": "RST Flag Count",
    "psh_flag_cnt": "PSH Flag Count", "ack_flag_cnt": "ACK Flag Count", "urg_flag_cnt": "URG Flag Count",
    "cwr_flag_count": "CWR Flag Count", "ece_flag_cnt": "ECE Flag Count",
    "down_up_ratio": "Down/Up Ratio", "pkt_size_avg": "Average Packet Size",
    "fwd_seg_size_avg": "Fwd Segment Size Avg", "bwd_seg_size_avg": "Bwd Segment Size Avg",
    "fwd_byts_b_avg": "Fwd Bytes/Bulk Avg", "fwd_pkts_b_avg": "Fwd Packet/Bulk Avg",
    "fwd_blk_rate_avg": "Fwd Bulk Rate Avg", "bwd_byts_b_avg": "Bwd Bytes/Bulk Avg",
    "bwd_pkts_b_avg": "Bwd Packet/Bulk Avg", "bwd_blk_rate_avg": "Bwd Bulk Rate Avg",
    "subflow_fwd_pkts": "Subflow Fwd Packets", "subflow_fwd_byts": "Subflow Fwd Bytes",
    "subflow_bwd_pkts": "Subflow Bwd Packets", "subflow_bwd_byts": "Subflow Bwd Bytes",
    "init_fwd_win_byts": "FWD Init Win Bytes", "init_bwd_win_byts": "Bwd Init Win Bytes",
    "fwd_act_data_pkts": "Fwd Act Data Pkts", "fwd_seg_size_min": "Fwd Seg Size Min",
    "active_mean": "Active Mean", "active_std": "Active Std", "active_max": "Active Max",
    "active_min": "Active Min", "idle_mean": "Idle Mean", "idle_std": "Idle Std",
    "idle_max": "Idle Max", "idle_min": "Idle Min",
}

# secondes (cicflowmeter Python) -> microsecondes (CIC-IDS2017)
TIME_COLS = [c for c in RENAME if c == "flow_duration" or "_iat_" in c or c.startswith(("active_", "idle_"))]

# valeurs du notebook 02 (config_pretraitement.json -> live_preprocessing)
RATE_FILL = {"Flow Bytes/s": 6e8, "Flow Packets/s": 3e6}
NEG_TIME_COLS = [
    "Flow Duration", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
]


def to_model_frame(df: pd.DataFrame, features_order: list) -> pd.DataFrame:
    """DataFrame cicflowmeter (colonnes brutes, une ligne par flux) -> DataFrame[features_order] pour le Pipeline."""
    d = df.copy()
    num = [c for c in RENAME if c in d.columns]
    d[num] = d[num].apply(pd.to_numeric, errors="coerce")
    for c in TIME_COLS:
        if c in d.columns:
            d[c] = d[c] * 1e6
    if {"init_fwd_win_byts", "init_bwd_win_byts", "protocol", "tot_bwd_pkts"} <= set(d.columns):
        non_tcp = d["protocol"] != 6
        d.loc[non_tcp, ["init_fwd_win_byts", "init_bwd_win_byts"]] = -1
        d.loc[~non_tcp & (d["tot_bwd_pkts"] == 0), "init_bwd_win_byts"] = -1
    d = d.rename(columns=RENAME)

    missing = [f for f in features_order if f not in d.columns]
    if missing:  # une feature absente ne doit jamais devenir 0 en silence
        raise KeyError(f"Colonnes cicflowmeter manquantes pour le modèle : {missing}")

    X = d[features_order].astype("float64")
    for c, cap in RATE_FILL.items():
        if c in X.columns:
            X[c] = X[c].replace(np.inf, cap)
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    neg = [c for c in NEG_TIME_COLS if c in X.columns]
    X[neg] = X[neg].clip(lower=0)
    return X


if __name__ == "__main__":  # auto-test : python -m dataset.feature_mapping
    feats = ["Dst Port", "Flow Duration", "Flow Bytes/s", "Bwd Init Win Bytes", "FWD Init Win Bytes"]
    raw = pd.DataFrame({"dst_port": [22, 80, 53], "flow_duration": [0.5, 0.0, -1e-6],
                        "flow_byts_s": [100.0, np.inf, np.nan], "protocol": [6, 6, 17],
                        "tot_bwd_pkts": [3, 0, 1], "init_fwd_win_byts": [64240, 512, 0],
                        "init_bwd_win_byts": [65160, 0, 0]})
    X = to_model_frame(raw, feats)
    assert list(X.columns) == feats
    assert X["Flow Duration"].tolist() == [500000.0, 0.0, 0.0]          # s -> µs, négatif -> 0
    assert X["Flow Bytes/s"].tolist() == [100.0, 6e8, 0.0]              # inf -> plafond, NaN -> 0
    assert X["Bwd Init Win Bytes"].tolist() == [65160, -1, -1]          # pas de retour / non TCP -> -1
    assert X["FWD Init Win Bytes"].tolist() == [64240, 512, -1]
    try:
        to_model_frame(raw.drop(columns="dst_port"), feats); raise AssertionError("KeyError attendu")
    except KeyError:
        pass
    print("feature_mapping : auto-test OK")
