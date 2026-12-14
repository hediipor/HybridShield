# Model card – HybridShield

**Modèle :** Random Forest (scénario B : CIC-IDS2017 version 2021 + train du labo), dans un Pipeline sklearn (StandardScaler + modèle).
**Mode d'entraînement :** complet
**Classes :** {'Normal': 0, 'DoS': 1, 'PortScan': 2, 'BruteForceSSH': 3}
**Entrée :** 25 features, non normalisées, dans l'ordre de `features.json`. Durées et IAT en **microsecondes**.

## À faire AVANT le modèle (passerelle)
- Infinity -> plafonds fixes (Flow Bytes/s = 6e8, Flow Packets/s = 3e6), NaN -> 0, durées négatives -> 0.
- Si les flux viennent de cicflowmeter Python : convertir secondes -> microsecondes, fenêtre TCP non observée = -1 (détails dans `labo_feature_check.json`).

## Résultats (une seule évaluation sur le test, en %)
| Scénario | Jeu d'évaluation | FPR | Recall DoS | Recall PortScan | Recall BruteForceSSH | F1 macro | Conforme |
|---|---|---|---|---|---|---|---|
| A : CIC seulement | Test CIC-IDS2017 | 0.32 | 99.99 | 99.76 | 100.00 | 99.27 | True |
| A : CIC seulement | Tout le labo (jamais vu) | – | 0.00 | 0.02 | 97.67 | – | – |
| B : CIC + labo | Test CIC-IDS2017 | 0.33 | 99.99 | 99.88 | 100.00 | 99.26 | True |
| B : CIC + labo | Test labo | – | 94.33 | 100.00 | 100.00 | – | – |

Critères : Recall >= 95 % sur chaque attaque et FPR < 2 %.

## Limites
- Les features d'entraînement viennent du CICFlowMeter d'Engelen et al. ; les flux du labo viennent de cicflowmeter Python (définitions et unités différentes). Le scénario A mesure cet écart.
- La classe BruteForceSSH repose sur les 2 980 flux de CIC-IDS2017 ; les flux du labo ne servent que d'indication (quelques dizaines).
- Les DoS de CIC-IDS2017 sont des attaques HTTP ; le SYN Flood vient du labo (hping3, fenêtre TCP de 512).
- Les features de fenêtre TCP et le port de destination peuvent servir de raccourci (voir l'étape 7 du notebook).
- Le test labo du scénario B vient de la même capture que son train (découpage temporel) : résultat optimiste.
- Modèle d'anomalie (attaques jamais vues) : One-Class SVM, seuil réglé pour ~1.5 % de fausses alertes sur la validation.

## Pipeline exporté sur les flux BRUTS du labo (cicflowmeter 0.4.0 + cfm_patch, conversion dataset/feature_mapping.py)
Ligne Normal = flux normaux qui déclencheraient une alerte ; autres lignes = flux d'attaque détectés dans la bonne classe.
Les captures PortScan, BruteForceSSH et DoS ont servi en partie à l'entraînement (70 % les plus anciens) : seule la ligne Normal est jamais vue.

| Capture | p>=0.5 | p>=0.7 | p>=0.8 | p>=0.9 | p>=0.95 | Flux bruts |
|---|---|---|---|---|---|---|
| Normal | 2.43 | 1.46 | 0.00 | 0.00 | 0.00 | 206 |
| PortScan | 100.00 | 99.98 | 0.10 | 0.01 | 0.00 | 65644 |
| BruteForceSSH | 100.00 | 97.67 | 95.35 | 88.37 | 88.37 | 43 |
| DoS | 99.97 | 99.97 | 99.97 | 1.53 | 1.31 | 1015681 |

## Versions
Python 3.13.18 ; scikit-learn==1.6.1 ; xgboost==3.4.1 ; pandas==2.2.3 ; numpy==2.4.6 ; cicflowmeter 0.4.0 + cfm_patch.

## Limites connues de cicflowmeter Python (même version et même cfm_patch obligatoires côté capteur)
- Le 1er paquet de chaque flux est compté deux fois (Total Fwd Packet +1, SYN Flag Count +1) : cause mesurée de l'échec
  du scénario A sur le PortScan du labo (98 % de détection si Total Fwd Packet est corrigé). Le modèle exporté a appris
  ce format : ne pas corriger ce bug côté capteur sans réentraîner.
- src_ip/dst_ip inversées en 0.4.0/0.4.1 : corrigé par dataset/cfm_patch.py (sans effet sur les features).
- BruteForceSSH repose surtout sur Dst Port (0 % de détection sans cette feature) : des sessions SSH normales peuvent
  être signalées avec une confiance inférieure à 0,8.
- DoS, test labo : 94,33 % sur les flux dédoublonnés (variantes rares) ; 99,97 % sur le trafic brut du SYN Flood (tableau ci-dessus).
