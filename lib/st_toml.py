"""Écriture TOML sûre pour les textes libres.

toml 0.10.2 échappe les chaînes avec repr() puis retouche le résultat : une barre oblique inverse suivie de « x »
(« C:\\Users\\xavier ») devient une séquence d'échappement réservée et le fichier ne se relit plus ; les
caractères de contrôle sont altérés sans erreur. Ce module garde l'encodeur de toml et remplace seulement
l'écriture des chaînes par l'échappement de la spécification TOML (chaîne de base entre guillemets).
"""
import pathlib
import tomllib

import toml

_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def dump_str(value):
    """Chaîne de base TOML qui se relit à l'identique."""
    out = []
    for ch in value:
        if ch in _SHORT:
            out.append(_SHORT[ch])
        elif ch < " " or ch == "\x7f":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


class _Encoder(toml.TomlEncoder):
    def __init__(self):
        super().__init__()
        self.dump_funcs[str] = dump_str


def dumps(config):
    """Comme toml.dumps, avec des chaînes correctement échappées."""
    return toml.dumps(config, encoder=_Encoder())


def dump(config, file):
    """Comme toml.dump, avec des chaînes correctement échappées."""
    file.write(dumps(config))


# Relecture. toml 0.10.2 relit mal des chaînes pourtant bien échappées (« " » seul ou « ""… » relu vide, caractère de
# contrôle suivi de « \\u » : erreur, « ,x » dans une liste : IndexError). tomllib (bibliothèque standard) suit la
# spécification ; toml reste en secours pour un fichier ancien que seul lui accepterait.
class DecodeError(ValueError):
    """Fichier TOML illisible, quelle que soit la bibliothèque et l'exception qu'elle lève."""


def loads(text):
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as first:
        try:
            return toml.loads(text)
        except Exception:  # noqa: BLE001 - TomlDecodeError, IndexError... : l'erreur de tomllib est la plus juste
            raise DecodeError(str(first)) from first


def load(path):
    """Fichier TOML (chemin ou pathlib.Path). UTF-8, avec ou sans BOM (éditeur Windows, PowerShell) ; à défaut,
    l'encodage du système, celui qu'utilisait l'ancien lecteur (fichier écrit à la main en cp1252)."""
    raw = pathlib.Path(path).read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        import locale
        text = raw.decode(locale.getpreferredencoding(False), errors="replace")
    return loads(text)
