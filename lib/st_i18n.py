"""Traduction côté serveur, pour les textes qui ne passent pas par le navigateur (courriels d'alerte, HERALD).

Même dictionnaire (lib/webui/static/i18n/fr.json) et même algorithme que lib/webui/static/js/st_i18n.js : clé exacte,
sinon le modèle « {0} » le plus précis (le plus de texte fixe), dont les valeurs sont elles-mêmes traduites
(profondeur 2). Une langue inconnue, ou l'anglais, laisse le texte tel quel.
"""
import json
import re
import threading
from pathlib import Path

DICTIONARIES = {"fr": Path(__file__).resolve().parent / "webui" / "static" / "i18n" / "fr.json"}
_CACHE = {}
_LOCK = threading.Lock()


def _load(lang):
    with _LOCK:
        if lang in _CACHE:
            return _CACHE[lang]
        exact, patterns = {}, []
        try:
            entries = json.loads(DICTIONARIES[lang].read_text(encoding="utf-8"))
        except (OSError, ValueError):
            entries = {}
        for en, tr in entries.items():
            if re.search(r"\{\d+\}", en):
                names, source = [], []
                for part in re.split(r"(\{\d+\})", en):
                    m = re.fullmatch(r"\{(\d+)\}", part)
                    if m:
                        names.append(m.group(1))
                        source.append("(.+?)")
                    else:
                        source.append(re.escape(part))
                patterns.append((re.compile("^" + "".join(source) + "$", re.S), names, tr,
                                 len(re.sub(r"\{\d+\}", "", en))))
            else:
                exact[en] = tr
        patterns.sort(key=lambda p: -p[3])  # le modèle le plus précis d'abord
        _CACHE[lang] = (exact, patterns)
        return _CACHE[lang]


def translate(text, lang, _depth=0):
    if lang not in DICTIONARIES or not isinstance(text, str):
        return text
    core = " ".join(text.split())
    if not core:
        return text
    exact, patterns = _load(lang)
    out = exact.get(core)
    if out is None:
        for regex, names, tr, _ in patterns:
            m = regex.match(core)
            if not m:
                continue
            values = {n: (translate(v, lang, _depth + 1) if _depth < 2 else v) for n, v in zip(names, m.groups())}
            out = re.sub(r"\{(\d+)\}", lambda g: values.get(g.group(1), ""), tr)
            break
    if out is None or out == core:
        return text
    lead = text[:len(text) - len(text.lstrip())]
    trail = text[len(text.rstrip()):]
    return lead + out + trail
