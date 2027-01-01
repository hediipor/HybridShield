"""Auto-test du tableau de bord : python dashboard/test_app.py (affiche OK)."""
import json
import os
import tempfile
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).with_name("app.py"))
DOSSIER = tempfile.TemporaryDirectory()  # effacé à la fin du test
JOURNAL = Path(DOSSIER.name, "responder.jsonl")


def lance(lignes):
    """Ouvre l'app sur ce journal, renvoie (app, tout le HTML)."""
    JOURNAL.write_text("".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in lignes), encoding="utf-8")
    os.environ["RESPONDER_LOG"] = str(JOURNAL)
    os.environ.pop("RESPONDER_DIR", None)
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception, app.exception
    return app, "".join(e.proto.body for e in app.get("html"))


def ev(age, action, ip="192.168.122.10", label="BruteForceSSH", source="ml", **k):
    return dict(ts=time.time() - age, action=action, ip=ip, label=label, source=source,
                confidence=0.9, reason="r", sid=None) | k


bloc = ev(100, "block", duration=600)

# journal vide, sans attaque, ou en partie illisible : un message, jamais une exception
assert lance([])[0].info
assert lance([{"ts": time.time(), "action": "start"}])[0].info
assert "encore" in lance(["pas du json", '{"ts": 1', bloc])[1]

# bannissement en cours, terminé, puis remplacé par un nouveau (donc levé entre-temps)
assert "Aucune adresse" in lance([ev(700, "block", duration=600)])[1]
app, _ = lance([ev(200, "block", duration=600), ev(50, "block", duration=3600, label="PortScan", source="suricata", sid=1000002)])
assert list(app.dataframe[-1].value["État"]) == ["En cours", "Levée avant la fin"]

# une ligne de résumé compte pour ses alertes ; les alertes isolées ne sont masquées que s'il y a un résumé
flood = [ev(30, "alert", ip="1.2.3.4", label="DoS") for _ in range(10)]
app, html = lance(flood)
assert len(app.dataframe[0].value) == 10 and "ML 10 " in html
app, html = lance(flood + [ev(20, "alert", ip=None, label="DoS", confidence=None, count=9198)])
assert len(app.dataframe[0].value) == 1 and "ML 9\u202f208 " in html

# classe inconnue et texte hostile dans le journal : affichés, jamais interprétés
assert "<script>" not in lance([ev(10, "block", duration=600, label="<script>x", ip="<script>y")])[1]

# tout décocher dans le filtre
app, _ = lance([bloc])
assert app.sidebar.multiselect[0].set_value([]).run().info and not app.exception
print("OK")
