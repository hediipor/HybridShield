"""Vérifie le contrat models/ : le Pipeline rechargé depuis le dépôt redonne les prédictions de l'export
sur des flux BRUTS de cicflowmeter (models/sample_flows.csv, colonnes cicflowmeter + "expected").

Usage, depuis la racine du dépôt :  python -m models.test_pipeline
"""
import json
from pathlib import Path

import joblib
import pandas as pd

from dataset.feature_mapping import to_model_frame

M = Path(__file__).resolve().parent
meta = json.loads((M / "features.json").read_text(encoding="utf-8"))
features = meta["features_order"]
id_to_class = {int(k): v for k, v in meta["id_to_class"].items()}

pipe = joblib.load(M / "hybridshield_pipeline.joblib")
flows = pd.read_csv(M / "sample_flows.csv")
X = to_model_frame(flows, features)

assert list(X.columns) == features, "ordre des features différent de features.json"
assert X.notna().all().all(), "NaN après conversion"
assert set(id_to_class.values()) == {"Normal", "PortScan", "BruteForceSSH", "DoS"}, "classes du contrat"

proba = pipe.predict_proba(X)
pred = pd.Series(pipe.classes_[proba.argmax(1)]).map(id_to_class)
bad = flows.assign(pred=pred.values)[pred.values != flows["expected"].values]
assert bad.empty, f"{len(bad)} prédictions différentes de l'export :\n{bad[['dst_port', 'expected', 'pred']]}"
print(f"OK : {len(flows)} flux bruts, prédictions identiques à l'export "
      f"({flows['expected'].value_counts().to_dict()})")
