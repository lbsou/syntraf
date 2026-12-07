"""La collecte de /metrics du serveur par VictoriaMetrics (lab/victoriametrics/scrape.yml) suit le protocole réel de
l'interface du serveur du lab (WEBUI_TLS de lab/config/server.toml) : en HTTPS vers une interface HTTP, chaque
collecte échouait (up = 0, tableau « Santé de SYNTRAF » vide) et laissait une ligne ERROR dans le journal du serveur."""
import re
import tomllib
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]


def test_victoriametrics_scrapes_the_server_with_its_real_scheme():
    server = tomllib.loads((LAB / "config" / "server.toml").read_text(encoding="utf-8")).get("SERVER", {})
    scheme = re.search(r"^\s*scheme:\s*(\w+)", (LAB / "victoriametrics" / "scrape.yml").read_text(encoding="utf-8"),
                       re.M)
    assert (scheme.group(1) if scheme else "http") == ("https" if server.get("WEBUI_TLS") else "http")
