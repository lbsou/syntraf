"""Lot 42 : S016, les données persistantes ne vivent plus dans <préfixe>/app (effacé à chaque réinstallation).

Le superviseur (ancien 0.45.46 comme nouveau) lance l'enfant avec SYNTRAF_BASE_DIR = dossier de son syntraf.py
(<préfixe>/app) ; lib/st_global.py en dérivait aussi le dossier des données (crypto/, paths.json, reachability.json) :
une réinstallation perdait l'identité de la sonde (clé X509 épinglée) ou du serveur. Décision : PRÉSERVATION SUR PLACE
(les lots 38 et 40, qui migraient ces données vers un autre dossier, sont remplacés par celui-ci).
- lib/st_global.py : SYNTRAF_INSTALL_DIR (releases, state.json : le superviseur) distinct de SYNTRAF_DATA_DIR (données) ;
  sans variable SYNTRAF_DATA_DIR, comportement inchangé (les lanceurs ne la posent plus) ;
- install.sh / install.ps1 : crypto/, paths.json, reachability.json de <préfixe>/app sont déplacés (renommage) dans
  <préfixe>/.syntraf-preserved avant l'effacement de app, puis remis dans le nouveau app ;
- uninstall.sh / uninstall.ps1 sans --purge : les mêmes éléments sont déplacés (renommage) dans le même
  <préfixe>/.syntraf-preserved, le reste de <préfixe> est supprimé, l'installation suivante les remet (plus de copie
  vers le dossier de données) ; --purge supprime <préfixe> entièrement et n'efface que les dossiers par défaut ;
- règle de conflit unique : l'élément présent dans app est celui en service et gagne ; celui que contenait déjà
  .syntraf-preserved y devient <élément>.old-<horodatage> (jamais effacé).
"""
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
TEMPLATES = REPO / "packaging" / "templates"
OLD_FILE = Path(__file__).resolve().parent / "data" / "st_updater_0_45_46.py"
ENV_NAMES = ("SYNTRAF_BASE_DIR", "SYNTRAF_DATA_DIR", "SYNTRAF_INSTALL_DIR", "SYNTRAF_SUPERVISED", "SYNTRAF_RELEASE_ID")


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ENV_NAMES}
    env.update(extra)
    return env


# ================================================================================================ 1. dérivation

PRINT_DIRS = ("import json; from lib.st_global import DefaultValues as D; "
              "print(json.dumps({'root': str(D.SYNTRAF_ROOT_DIR), 'data': str(D.SYNTRAF_DATA_DIR), "
              "'install': str(getattr(D, 'SYNTRAF_INSTALL_DIR', None)), 'pid': D.SYNTRAF_PID_FILE, "
              "'proc': D.SYNTRAF_PROC_DIR, 'server_x509': D.DEFAULT_SERVER_X509_SELFSIGNED_DIRECTORY, "
              "'client_x509': D.DEFAULT_CLIENT_X509_SELFSIGNED_DIRECTORY, 'web_x509': D.DEFAULT_WEBUI_X509_SELFSIGNED_DIRECTORY, "
              "'rsa': D.DEFAULT_IPERF3_RSA_KEY_DIRECTORY}))")


def dirs(tmp_path, **env):
    out = subprocess.run([sys.executable, "-c", PRINT_DIRS], cwd=REPO, env=clean_env(**env), capture_output=True,
                         text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-800:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_without_variables_both_directories_are_the_code_root(tmp_path):
    d = dirs(tmp_path)
    assert d["data"] == d["install"] == d["root"]


def test_base_dir_alone_keeps_the_previous_behaviour_for_deployed_hosts_and_the_lab(tmp_path):
    base = str(tmp_path / "base")
    d = dirs(tmp_path, SYNTRAF_BASE_DIR=base)
    assert d["data"] == d["install"] == str(Path(base).absolute())
    assert d["client_x509"] == os.path.join(d["data"], "crypto", "CLIENT_X509_SELFSIGNED_DIRECTORY")


def test_launcher_data_dir_separates_the_data_from_the_installation(tmp_path):
    """Le superviseur pose SYNTRAF_BASE_DIR = <préfixe>/app ; SYNTRAF_DATA_DIR, si elle est posée, sépare les données."""
    app, data = str(tmp_path / "prefix" / "app"), str(tmp_path / "var" / "lib")
    d = dirs(tmp_path, SYNTRAF_BASE_DIR=app, SYNTRAF_DATA_DIR=data)
    assert d["install"] == str(Path(app).absolute()) and d["data"] == str(Path(data).absolute())
    assert d["pid"] == os.path.join(d["data"], "syntraf.pid") and d["proc"] == os.path.join(d["data"], "proc")
    for key, leaf in (("server_x509", "SERVER_X509_SELFSIGNED_DIRECTORY"), ("client_x509", "CLIENT_X509_SELFSIGNED_DIRECTORY"),
                      ("web_x509", "WEBUI_X509_SELFSIGNED_DIRECTORY"), ("rsa", "rsa_key_iperf3")):
        assert d[key] == os.path.join(d["data"], "crypto", leaf)


def test_data_dir_alone_does_not_move_the_installation(tmp_path):
    data = str(tmp_path / "data")
    d = dirs(tmp_path, SYNTRAF_DATA_DIR=data)
    assert d["data"] == str(Path(data).absolute()) and d["install"] == d["root"]


# ================================================================================ 2. chaque usage a son dossier

DATA_TOKENS = ('"crypto"', "paths.json", "reachability.json", "client_releases.json", "'.env'", "syntraf.pid", '"proc"',
               "AlertHistory(", "targets.json", "status.json", "host_selftests.json",
               "client_addresses.json", '"mnat"')  # alerts_history.jsonl et alerts_open.json
# (lib/st_alert_history.py) ; targets.json : derniers résultats des cibles externes (lib/st_targets_server.py) ;
# status.json : état de la sonde lu par l'icône de la zone de notification (lib/st_probe_status.py) ;
# mnat : copie privée de l'outil MNAT et ses résultats, recréée au besoin (lib/st_target_mnat.py)


def test_every_use_of_the_data_directory_is_a_data_use():
    """Exhaustif : hors de sa définition, SYNTRAF_DATA_DIR ne sert qu'aux données (clés, carnets, pid, proc, .env) ;
    releases, state.json, confirmation et cache des releases passent par SYNTRAF_INSTALL_DIR."""
    offenders = []
    files = [p for p in (REPO / "lib").rglob("*.py")] + [REPO / "syntraf.py"]
    for path in files:
        for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0]
            if "SYNTRAF_DATA_DIR" not in code or re.match(r"\s+SYNTRAF_DATA_DIR = ", code):
                continue
            if not any(token in code for token in DATA_TOKENS):
                offenders.append(f"{path.relative_to(REPO)}:{no}: {line.strip()}")
    assert not offenders, "\n".join(offenders)


@pytest.fixture
def dirs_split(tmp_path, monkeypatch):
    """Dossier d'installation (state.json) ≠ dossier des données ; hors du superviseur."""
    import lib.st_process_and_thread  # noqa: F401 - charge st_mesh dans l'ordre du serveur
    from lib.st_global import DefaultValues
    install, data = tmp_path / "install", tmp_path / "data"
    install.mkdir()
    data.mkdir()
    monkeypatch.setattr(DefaultValues, "SYNTRAF_INSTALL_DIR", install, raising=False)
    monkeypatch.setattr(DefaultValues, "SYNTRAF_DATA_DIR", data)
    return install, data


def recorder(monkeypatch, module, name, result=None):
    calls = []

    def spy(*args, **kwargs):
        calls.append(args)
        return result
    monkeypatch.setattr(module, name, spy)
    return calls


def test_client_hold_confirmation_uses_the_installation_directory(dirs_split, monkeypatch):
    from lib import st_mesh, st_updater
    install, _ = dirs_split
    monkeypatch.setenv(st_updater.ENV_RELEASE, "r2")
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    calls = recorder(monkeypatch, st_updater, "hold_possible", False)
    st_mesh.client_hold_confirmation()
    assert calls == [(str(install), "r2")]


def test_last_failed_release_reads_the_installation_state(dirs_split, monkeypatch):
    from lib import st_mesh, st_updater
    install, _ = dirs_split
    calls = recorder(monkeypatch, st_updater, "read_state", {"failed": ["x"]})
    assert st_mesh.last_failed_release() == "x"
    assert calls == [(str(install),)]


def test_client_confirm_release_confirms_in_the_installation_state(dirs_split, monkeypatch):
    from lib import st_mesh, st_updater
    install, _ = dirs_split
    monkeypatch.setenv(st_updater.ENV_RELEASE, "r2")
    calls = recorder(monkeypatch, st_updater, "confirm", True)
    st_mesh.client_confirm_release()
    assert calls == [(str(install), "r2")]


def test_client_update_command_works_in_the_installation_directory(dirs_split, monkeypatch):
    """UPDATE d'une release déjà installée et en attente : lue dans state.json de l'installation, bascule redemandée
    là, rien n'est téléchargé ni écrit dans le dossier des données."""
    from lib import st_identity, st_mesh, st_updater
    install, data = dirs_split
    up_state = {"current": "r9", "previous": "r1", "pending": {"id": "r9", "since": 1, "attempts": 1}, "failed": []}
    st_updater._write_state(str(install), up_state)
    monkeypatch.delenv(st_updater.ENV_CHILD, raising=False)   # sans état trouvé, le téléchargement serait refusé
    monkeypatch.setattr(st_identity, "verify_release", lambda *a, **k: True)
    monkeypatch.setattr(st_mesh, "running_release", lambda: "r1")
    sent = []
    monkeypatch.setattr(st_mesh, "sock_send", lambda conn, payload, command: sent.append(payload))
    restarts = recorder(monkeypatch, st_updater, "request_restart")
    st_mesh.client_command_update({"CLIENT": {}}, None, {"PAYLOAD": {"RELEASE": "r9", "SHA256": "0" * 64, "SIZE": 10,
                                                                    "SIGNATURE": "x"}})
    assert restarts == [(str(install),)]
    assert [s["STATE"] for s in sent] == ["STAGED"]
    assert not (data / "releases").exists()


def test_the_release_served_to_probes_is_cached_under_the_installation(dirs_split, monkeypatch):
    from lib import st_mesh, st_release
    install, _ = dirs_split
    calls = recorder(monkeypatch, st_release, "builtin", {"id": "other", "path": "x", "size": 1})
    monkeypatch.setattr(st_mesh, "sock_send", lambda *a, **k: None)
    st_mesh.server_send_release_chunk(None, {"RELEASE": "r"})
    assert [c[1] for c in calls] == [install]


def test_server_operations_use_the_installation_directory(dirs_split, monkeypatch):
    from lib import st_github_update as gu, st_release, st_updater
    from lib import st_mesh_group_ops as ops
    install, _ = dirs_split
    monkeypatch.setenv(st_updater.ENV_CHILD, "1")
    monkeypatch.setattr(ops.store, "log_event", lambda *a, **k: None)
    state = {"config": {}, "config_file_path": "x"}
    restarts = recorder(monkeypatch, st_updater, "request_restart")
    ops.restart_server(state, actor="a")
    assert restarts == [(str(install),)]
    reads = recorder(monkeypatch, st_updater, "read_state", {"pending": None, "failed": []})
    ops.server_update_status(state)
    assert reads == [(str(install),)]
    applied = recorder(monkeypatch, gu, "apply", {"version": "v", "release": "r"})
    monkeypatch.setattr(ops.store, "log_event", lambda *a, **k: None)
    ops.server_update_apply(state, actor="a")
    assert [c[2] for c in applied] == [str(install)]
    built = recorder(monkeypatch, st_release, "builtin", {"id": "x"})
    ops.builtin_release()
    assert [c[1] for c in built] == [install]


def test_server_release_confirmation_uses_the_installation_directory(dirs_split, monkeypatch):
    import syntraf
    from lib import st_github_update as gu, st_updater
    install, _ = dirs_split
    monkeypatch.setenv(st_updater.ENV_RELEASE, "R")
    monkeypatch.setattr(syntraf, "_SERVER_STARTED_AT", 0.0)
    monkeypatch.setattr(syntraf, "_RELEASE_CONFIRMED", [])
    monkeypatch.setattr(gu.CHECKER, "maybe", lambda *a, **k: False)
    calls = recorder(monkeypatch, st_updater, "confirm", True)
    syntraf.server_update_tick({})
    assert calls == [(str(install), "R")]


def test_the_data_stays_in_the_data_directory(dirs_split, monkeypatch):
    from lib import st_paths, st_reach
    from lib import st_mesh_group_ops as ops
    install, data = dirs_split
    monkeypatch.setattr(st_paths, "_STORE", [])
    monkeypatch.setattr(st_reach, "_STORE", [])
    assert Path(st_paths.store().path) == data / "paths.json"
    assert Path(st_reach.store().path) == data / "reachability.json"
    assert Path(ops._cert_store({}).directory) == data / "crypto"


# ====================================================== 3. le superviseur lance l'enfant avec l'environnement du lanceur

CHILD = r"""
import json, os, sys
sys.path.insert(0, {repo!r})
from lib.st_global import DefaultValues as D
env = {{k: v for k, v in os.environ.items() if k.startswith("SYNTRAF_")}}
with open({out!r}, "w") as f:
    json.dump({{"env": env, "data": str(D.SYNTRAF_DATA_DIR), "install": str(getattr(D, "SYNTRAF_INSTALL_DIR", None))}}, f)
"""


def load_old():
    spec = importlib.util.spec_from_file_location("st_updater_0_45_46", OLD_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def restore_signals():
    saved = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)}
    yield
    for n, h in saved.items():
        signal.signal(n, h)


@pytest.mark.parametrize("which", ["0.45.46", "actuel"])
def test_the_launcher_data_dir_reaches_the_child_under_the_supervisor(tmp_path, monkeypatch, restore_signals, which):
    """Les superviseurs remplacent SYNTRAF_BASE_DIR mais transmettent le reste : SYNTRAF_DATA_DIR arrive à l'enfant."""
    from lib import st_updater
    supervisor = load_old() if which == "0.45.46" else st_updater
    app, data, out = tmp_path / "prefix" / "app", tmp_path / "var" / "lib", tmp_path / "child.json"
    app.mkdir(parents=True)
    data.mkdir(parents=True)
    (app / "syntraf.py").write_text(CHILD.format(repo=str(REPO), out=str(out)), encoding="utf-8")
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SYNTRAF_BASE_DIR", str(data))      # l'environnement du lanceur
    monkeypatch.setenv("SYNTRAF_DATA_DIR", str(data))
    assert supervisor.supervise(str(app), [], poll_s=0) == 0
    seen = json.loads(out.read_text(encoding="utf-8"))
    assert seen["env"]["SYNTRAF_BASE_DIR"] == str(app)                     # le superviseur, lui, n'a pas changé
    assert seen["env"]["SYNTRAF_DATA_DIR"] == str(data)
    assert Path(seen["data"]) == data.absolute()                           # les clés restent hors de <préfixe>/app
    assert Path(seen["install"]) == app.absolute()                         # state.json, releases : chez le superviseur



# ===================================================================== 4. préservation, en shell (install.sh, uninstall.sh)

def sh_run(cmd, script, timeout):
    """Le script part en octets : en mode texte, Windows y mettrait des fins de ligne CRLF que sh refuse."""
    out = subprocess.run(cmd, input=script.encode("utf-8"), capture_output=True, timeout=timeout)
    return subprocess.CompletedProcess(cmd, out.returncode, out.stdout.decode("utf-8", "replace"),
                                       out.stderr.decode("utf-8", "replace"))


def run_sh(script, images=("alpine:3", "debian:12-slim"), container_only=False):
    """Exécute le script `sh` dans un conteneur jetable sans réseau (jamais sur l'hôte Windows) ; sous Linux (image du
    lab), directement. Une sortie standard par image."""
    if shutil.which("docker"):
        results = []
        for image in images:
            if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
                continue
            out = sh_run(["docker", "run", "--rm", "-i", "--network", "none", image, "sh", "-s"], script, 300)
            assert out.returncode == 0, f"{image}: {out.stdout[-800:]}{out.stderr[-800:]}"
            results.append(out.stdout)
        if results:
            return results
    if container_only or os.name == "nt" or not shutil.which("sh"):
        pytest.skip("ni conteneur jetable ni shell POSIX disponibles")
    out = sh_run(["sh", "-s"], script, 120)
    assert out.returncode == 0, out.stdout[-800:] + out.stderr[-800:]
    return [out.stdout]


def template(name):
    return (TEMPLATES / name).read_text(encoding="utf-8").replace("\r\n", "\n")


def install_sh_functions():
    """Les fonctions de préservation de install.sh : de `APP_DATA=` jusqu'au contrôle de la glibc."""
    text = template("install.sh")
    start, end = text.index('APP_DATA="crypto'), text.index("# glibc trop ancienne")
    return text[start:end]


def install_sh_sequence():
    """Le remplacement du code tel que install.sh l'écrit : mise à l'abri, effacement, copie, remise."""
    text = template("install.sh")
    start = text.index('preserve_app_data "$PREFIX"')
    end = text.index('restore_app_data "$PREFIX"\n') + len('restore_app_data "$PREFIX"\n')
    return text[start:end]


def container_ok():
    """Ces scripts écrivent dans /opt et /var : un conteneur jetable, jamais l'hôte."""
    if shutil.which("docker"):
        return True
    return os.name != "nt" and os.path.exists("/.dockerenv") and hasattr(os, "geteuid") and os.geteuid() == 0


def run_in_throwaway(script):
    if not container_ok():
        pytest.skip("conteneur jetable indisponible (uninstall.sh écrit dans /opt et /var)")
    if shutil.which("docker"):
        outs = run_sh(script, container_only=True)
    else:
        out = sh_run(["sh", "-s"], script, 120)
        assert out.returncode == 0, out.stdout[-800:] + out.stderr[-800:]
        outs = [out.stdout]
    return outs


def parse(out):
    return dict(line.split("=", 1) for line in out.splitlines() if re.match(r"^[A-Za-z_0-9]+=", line))


# Un prefixe/app d'avant : identité (droits 0700/0600), carnets, et du code qui n'a rien à voir avec les données.
# step.sh = les fonctions + la séquence d'install.sh (ou la désinstallation) ; $PREFIX, $DATA_DIR et $HERE y sont posés.
SH_BASE = r"""
set -eu
W=${W:-$(mktemp -d)}
PREFIX=${PREFIX:-$W/opt/syntraf-probe}; DATA_DIR=${DATA_DIR:-$W/var/lib/syntraf-probe}; HERE=$W/pkg
APP=$PREFIX/app
mkdir -p "$PREFIX" "$DATA_DIR" "$HERE/payload/app/lib"
echo NEW-CODE > "$HERE/payload/app/syntraf.py"; echo NEW-LIB > "$HERE/payload/app/lib/a.py"

make_identity() {
    mkdir -p "$1/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY" "$1/crypto/rsa_key_iperf3"
    chmod 700 "$1/crypto" "$1/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY" "$1/crypto/rsa_key_iperf3"
    echo "$2-KEY" > "$1/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem"
    chmod 600 "$1/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem"
    echo "$2-PATHS" > "$1/paths.json"; chmod 640 "$1/paths.json"
    echo "$2-REACH" > "$1/reachability.json"
}
make_old_app() {
    mkdir -p "$APP/lib" "$APP/releases" "$APP/proc"
    echo OLD-CODE > "$APP/syntraf.py"; echo OLD-LIB > "$APP/lib/old.py"; echo state > "$APP/releases/state.json"
    make_identity "$APP" "$1"
}
mode() { stat -c %a "$1"; }
show() {
    echo "key=$(cat "$APP/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem" 2>/dev/null || echo none)"
    echo "paths=$(cat "$APP/paths.json" 2>/dev/null || echo none)"
    echo "reach=$(cat "$APP/reachability.json" 2>/dev/null || echo none)"
    echo "code=$(cat "$APP/syntraf.py" 2>/dev/null || echo none)"
    echo "oldlib=$(test -e "$APP/lib/old.py" && echo yes || echo no)"
    echo "keep=$(test -e "$PREFIX/.syntraf-preserved" && echo yes || echo no)"
    echo "m_crypto=$(mode "$APP/crypto" 2>/dev/null || echo none)"
    echo "m_sub=$(mode "$APP/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY" 2>/dev/null || echo none)"
    echo "m_key=$(mode "$APP/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem" 2>/dev/null || echo none)"
    echo "m_paths=$(mode "$APP/paths.json" 2>/dev/null || echo none)"
}
"""


def sh_step(funcs_and_body):
    """Écrit le pas dans un fichier et l'exécute à part : son code de retour et ses messages sont observables."""
    return ("cat > \"$W/step.sh\" <<'END_OF_STEP'\nset -eu\n" + funcs_and_body + "\nEND_OF_STEP\n"
            'rc=0; PREFIX=$PREFIX DATA_DIR=$DATA_DIR HERE=$HERE sh "$W/step.sh" >"$W/out" 2>"$W/err" || rc=$?\n'
            'echo "rc=$rc"; echo "msg=$(cat "$W/out" "$W/err" | tr \'\\n\' \'|\')"\n')


def reinstall_step():
    return sh_step(install_sh_functions() + "\n" + install_sh_sequence())


def test_a_reinstall_keeps_the_identity_with_its_rights_and_replaces_the_code():
    script = SH_BASE + r"""
make_old_app OLD
inode_before=$(stat -c %i "$APP/crypto")
""" + reinstall_step() + r"""
show
echo "same_inode=$([ "$(stat -c %i "$APP/crypto")" = "$inode_before" ] && echo yes || echo no)"
echo "newlib=$(cat "$APP/lib/a.py")"
echo "state_gone=$(test -e "$APP/releases" && echo no || echo yes)"
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH")
        assert (got["code"], got["newlib"], got["oldlib"], got["state_gone"]) == ("NEW-CODE", "NEW-LIB", "no", "yes")
        assert (got["m_crypto"], got["m_sub"], got["m_key"], got["m_paths"]) == ("700", "700", "600", "640")
        assert got["keep"] == "no" and got["same_inode"] == "yes"        # renommage : rien n'a été copié


def test_a_fresh_install_and_an_install_without_data_touch_nothing():
    script = SH_BASE + reinstall_step() + r"""
show
echo "data_dir=$(ls -A "$DATA_DIR" | tr '\n' ' ')"
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0" and got["msg"] == "", out
        assert (got["key"], got["paths"], got["code"], got["keep"]) == ("none", "none", "NEW-CODE", "no")
        assert got["data_dir"].strip() == ""
    script = SH_BASE + "mkdir -p \"$APP\"; echo OLD-CODE > \"$APP/syntraf.py\"\n" + reinstall_step() + "show\n"
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0" and (got["code"], got["key"], got["keep"]) == ("NEW-CODE", "none", "no")


def test_an_interrupted_reinstall_is_resumed_without_losing_or_overwriting_anything():
    # 1) interrompue après la mise à l'abri : plus de app, tout est dans .syntraf-preserved
    script = SH_BASE + r"""
make_old_app OLD
mkdir -p "$PREFIX/.syntraf-preserved"
mv "$APP/crypto" "$APP/paths.json" "$APP/reachability.json" "$PREFIX/.syntraf-preserved/"
rm -rf "$APP"
""" + reinstall_step() + "show\n"
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"], got["code"], got["keep"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "NEW-CODE", "no")
        assert (got["m_crypto"], got["m_key"]) == ("700", "600")
    # 2) interrompue en cours de mise à l'abri : crypto est à l'abri, paths.json et reachability.json sont encore dans app
    script = SH_BASE + r"""
make_old_app OLD
mkdir -p "$PREFIX/.syntraf-preserved"; mv "$APP/crypto" "$PREFIX/.syntraf-preserved/"
""" + reinstall_step() + "show\n"
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"], got["keep"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "no")
    # 3) un élément existe des deux côtés : celui de app est EN SERVICE et gagne ; l'autre est écarté en .old-<horodatage>
    #    dans .syntraf-preserved (rien n'est effacé) et le dossier est gardé
    script = SH_BASE + r"""
make_old_app FRESH
mkdir -p "$PREFIX/.syntraf-preserved"; make_identity "$PREFIX/.syntraf-preserved" ORIGINAL
""" + reinstall_step() + r"""
show
echo "old=$(cat "$PREFIX"/.syntraf-preserved/crypto.old-*/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem 2>/dev/null || echo none)"
echo "old_paths=$(cat "$PREFIX"/.syntraf-preserved/paths.json.old-* 2>/dev/null || echo none)"
echo "keep_content=$(ls -A "$PREFIX/.syntraf-preserved" | sed 's/\.old-[0-9-]*$/.old/' | sort | tr '\n' ' ')"
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"]) == ("FRESH-KEY", "FRESH-PATHS", "FRESH-REACH")
        assert (got["old"], got["old_paths"], got["keep"]) == ("ORIGINAL-KEY", "ORIGINAL-PATHS", "yes")
        assert got["keep_content"].split() == ["crypto.old", "paths.json.old", "reachability.json.old"]
        assert "Attention" in got["msg"]


def test_an_element_already_in_the_new_code_is_not_overwritten_and_the_preserved_one_stays():
    script = SH_BASE + r"""
make_old_app OLD
mkdir -p "$HERE/payload/app/crypto"; echo FROM-PACKAGE > "$HERE/payload/app/crypto/x.pem"
""" + reinstall_step() + r"""
echo "pkg=$(cat "$APP/crypto/x.pem")"
echo "kept=$(cat "$PREFIX/.syntraf-preserved/crypto/CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem")"
echo "paths=$(cat "$APP/paths.json")"
echo "keep_content=$(ls -A "$PREFIX/.syntraf-preserved" | tr '\n' ' ')"
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0" and got["pkg"] == "FROM-PACKAGE" and got["kept"] == "OLD-KEY", out
        assert got["paths"] == "OLD-PATHS" and got["keep_content"].strip() == "crypto"
        assert "Attention" in got["msg"]


def test_a_failing_move_stops_the_installer_before_the_code_is_erased():
    script = SH_BASE + r"""
make_old_app OLD
""" + sh_step("mv() { return 1; }\n" + install_sh_functions() + "\n" + install_sh_sequence()) + r"""
show
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] != "0" and got["code"] == "OLD-CODE", out         # app n'a pas été effacé ni remplacé


UNINSTALL_STEP = r"""
echo probe > /w/pkg/payload/ROLE
cat > /w/pkg/uninstall.sh <<'END_OF_UNINSTALL'
__UNINSTALL__
END_OF_UNINSTALL
"""


def uninstall_script(body):
    # sans conteneur par test (image du lab, directement) : repartir d'un état propre
    pre = "set -eu\nrm -rf /w /opt/syntraf-probe /var/lib/syntraf-probe /etc/syntraf-probe /var/log/syntraf-probe\nW=/w; PREFIX=/opt/syntraf-probe; DATA_DIR=/var/lib/syntraf-probe; P=$PREFIX; D=$DATA_DIR\n"
    return pre + SH_BASE + UNINSTALL_STEP.replace("__UNINSTALL__", template("uninstall.sh")) + body


KEY = "CLIENT_X509_SELFSIGNED_DIRECTORY/private_key_client.pem"
LAST_KEPT = ("SYNTRAF probe désinstallé. Gardés : /etc/syntraf-probe, /var/lib/syntraf-probe, /var/log/syntraf-probe ; "
             "identité et état gardés dans /opt/syntraf-probe/.syntraf-preserved, remis en place par la prochaine installation ; "
             "--purge pour tout effacer.")


def test_uninstall_without_purge_renames_the_identity_aside_then_the_next_install_puts_it_back():
    script = uninstall_script(r"""
mkdir -p /etc/syntraf-probe /var/log/syntraf-probe
make_old_app OLD
ino_crypto=$(stat -c %i "$APP/crypto"); ino_paths=$(stat -c %i "$APP/paths.json")
last=$(sh /w/pkg/uninstall.sh 2>&1 | tail -1)
echo "last=$last"
K=$P/.syntraf-preserved
echo "prefix_content=$(ls -A $P | tr '\n' ' ')"
echo "keep_content=$(ls -A $K | tr '\n' ' ')"
echo "keep_modes=$(mode $K)/$(mode $K/crypto)/$(mode $K/crypto/__KEY__)/$(mode $K/paths.json)"
echo "kept_inodes=$([ "$(stat -c %i $K/crypto)" = "$ino_crypto" ] && [ "$(stat -c %i $K/paths.json)" = "$ino_paths" ] && echo yes || echo no)"
echo "data_content=$(ls -A $D | tr '\n' ' ')"
""".replace("__KEY__", KEY) + r"""
""" + reinstall_step() + r"""
show
echo "back_inodes=$([ "$(stat -c %i $APP/crypto)" = "$ino_crypto" ] && [ "$(stat -c %i $APP/paths.json)" = "$ino_paths" ] && echo yes || echo no)"
echo "data_after=$(ls -A $D | tr '\n' ' ')"
""")
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["last"] == LAST_KEPT, out
        assert got["prefix_content"].strip() == ".syntraf-preserved"            # tout le reste de <préfixe> est supprimé
        assert got["keep_content"].split() == ["crypto", "paths.json", "reachability.json"]
        assert got["keep_modes"] == "700/700/600/640" and got["kept_inodes"] == "yes"
        assert got["data_content"].strip() == "" and got["data_after"].strip() == ""     # plus de détour par les données
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"], got["code"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "NEW-CODE")
        assert (got["m_crypto"], got["m_sub"], got["m_key"], got["m_paths"]) == ("700", "700", "600", "640")
        assert got["keep"] == "no" and got["back_inodes"] == "yes" and "syntraf-app-data" not in out


def test_the_identity_comes_back_even_when_the_data_directory_is_not_the_default_one():
    # installation faite avec --data-dir : le dossier de données ne joue plus aucun rôle dans la remise en place
    script = uninstall_script(r"""
make_old_app OLD
mkdir -p /srv/ailleurs
sh /w/pkg/uninstall.sh >/dev/null
mkdir -p "$PREFIX"; DATA_DIR=/srv/ailleurs
""" + reinstall_step() + r"""
show
echo "elsewhere=$(ls -A /srv/ailleurs | tr '\n' ' ')"
echo "default_data=$(ls -A $D | tr '\n' ' ')"
""")
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"], got["keep"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "no")
        assert got["elsewhere"].strip() == "" and got["default_data"].strip() == ""


def test_uninstall_conflict_the_element_in_service_wins_and_the_other_is_set_aside_not_erased():
    script = uninstall_script(r"""
make_old_app FRESH
mkdir -p "$PREFIX/.syntraf-preserved"; make_identity "$PREFIX/.syntraf-preserved" ORIGINAL
K=$P/.syntraf-preserved
echo "warn=$(sh /w/pkg/uninstall.sh 2>&1 >/dev/null | grep -c 'Attention' || true)"
echo "kept=$(cat $K/crypto/__KEY__)"
echo "kept_paths=$(cat $K/paths.json)"
echo "old=$(cat $K/crypto.old-*/__KEY__)"
echo "old_paths=$(cat $K/paths.json.old-*)"
echo "old_reach=$(cat $K/reachability.json.old-*)"
echo "keep_count=$(ls -A $K | wc -l)"
mkdir -p "$PREFIX"
""".replace("__KEY__", KEY) + reinstall_step() + r"""
show
echo "keep_after=$(ls -A $K | sed 's/\.old-[0-9-]*$/.old/' | sort | tr '\n' ' ')"
echo "old_after=$(cat $K/crypto.old-*/__KEY__)"
""".replace("__KEY__", KEY))
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["warn"] == "3", out                                           # un avertissement par élément écarté
        assert (got["kept"], got["kept_paths"]) == ("FRESH-KEY", "FRESH-PATHS")
        assert (got["old"], got["old_paths"], got["old_reach"]) == ("ORIGINAL-KEY", "ORIGINAL-PATHS", "ORIGINAL-REACH")
        assert got["keep_count"] == "6"
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"]) == ("FRESH-KEY", "FRESH-PATHS", "FRESH-REACH")
        assert got["keep"] == "yes" and got["old_after"] == "ORIGINAL-KEY"       # les .old-* restent : le dossier est gardé
        assert got["keep_after"].split() == ["crypto.old", "paths.json.old", "reachability.json.old"]


def test_a_rollback_to_an_older_package_then_uninstall_and_reinstall_brings_back_the_latest_identity():
    """Audit 43 (sC.sh) : un package antérieur ignore .syntraf-preserved ; l'identité en service à la désinstallation
    suivante (celle d'app) doit être celle qui revient, l'ancienne restant à côté en .old-*."""
    script = uninstall_script(r"""
K=$P/.syntraf-preserved
make_old_app X
sh /w/pkg/uninstall.sh >/dev/null
# paquet antérieur : n'a jamais entendu parler de .syntraf-preserved ; l'identité Y naît au démarrage
mkdir -p "$APP/lib"; echo OLDPKG > "$APP/syntraf.py"; make_identity "$APP" Y
sh /w/pkg/uninstall.sh >/dev/null 2>&1
echo "kept=$(cat $K/crypto/__KEY__)"
mkdir -p "$PREFIX"
""".replace("__KEY__", KEY) + reinstall_step() + r"""
show
echo "old=$(cat $K/crypto.old-*/__KEY__)"
""".replace("__KEY__", KEY))
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["kept"] == "Y-KEY" and got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"]) == ("Y-KEY", "Y-PATHS", "Y-REACH")
        assert got["old"] == "X-KEY" and got["keep"] == "yes"


def test_uninstall_with_nothing_to_keep_says_what_it_always_said_and_purge_removes_the_whole_prefix():
    script = uninstall_script(r"""
mkdir -p $P/app; echo code > $P/app/syntraf.py
out=$(sh /w/pkg/uninstall.sh)
echo "last=$(echo "$out" | tail -1)"
echo "created=$(ls -A $D | tr '\n' ' ')"
echo "prefix_gone=$(test -e $P && echo no || echo yes)"
make_old_app OLD
sh /w/pkg/uninstall.sh >/dev/null
test -d $P/.syntraf-preserved
mkdir -p "$P/app"; make_identity "$P/app" OLD2 ; echo junk > $P/leftover
sh /w/pkg/uninstall.sh --purge | tail -1
echo "purged=$(test -e $D && echo no || echo yes)"
echo "prefix_purged=$(test -e $P && echo no || echo yes)"
""")
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["last"] == "SYNTRAF probe désinstallé. Gardés : /etc/syntraf-probe, /var/lib/syntraf-probe, /var/log/syntraf-probe (--purge pour les effacer)."
        assert got["created"].strip() == "" and got["prefix_gone"] == "yes"
        assert got["purged"] == "yes" and "configuration, données et journaux effacés" in out
        assert got["prefix_purged"] == "yes"                      # .syntraf-preserved comprise


@pytest.mark.parametrize("shared", ["/var/log", "/etc"])
def test_purge_never_erases_a_shared_directory_chosen_with_the_installer_options(shared):
    """Audit 41 (s_uninst.sh) : une installation faite avec --log-dir /var/log ; uninstall.sh --purge lisait le lanceur
    et effaçait /var/log tout entier. Il n'efface que les dossiers par défaut de SYNTRAF."""
    script = uninstall_script(r"""
SHARED=__SHARED__
mkdir -p $P/bin $P/app /etc/syntraf-probe /var/lib/syntraf-probe /var/log/syntraf-probe /var/log/autre_service
echo x > /var/log/autre_service/journal; echo y > /etc/syntraf-probe/config.toml; echo z > /var/log/syslog.test
cat > $P/bin/run-syntraf <<EOF
#!/bin/sh
export SYNTRAF_BASE_DIR="$D"
export SYNTRAF_DATA_DIR="$D"
exec "$P/python/bin/python3" "$P/app/syntraf.py" -c "/etc/syntraf-probe/config.toml" -l "$SHARED"
EOF
echo precious > "$SHARED/precieux.txt"
sh /w/pkg/uninstall.sh --purge >/dev/null
echo "shared=$(test -d "$SHARED" && echo yes || echo NO)"
echo "precious=$(cat "$SHARED/precieux.txt" 2>/dev/null || echo none)"
echo "other=$(cat /var/log/autre_service/journal 2>/dev/null || echo none)"
echo "own_log=$(test -e /var/log/syntraf-probe && echo kept || echo gone)"
echo "own_conf=$(test -e /etc/syntraf-probe && echo kept || echo gone)"
echo "own_data=$(test -e $D && echo kept || echo gone)"
""".replace("__SHARED__", shared))
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["shared"] == "yes" and got["precious"] == "precious" and got["other"] == "x", out
        assert (got["own_log"], got["own_conf"], got["own_data"]) == ("gone", "gone", "gone")


def test_the_scripts_do_not_depend_on_the_launcher_or_a_migration_any_more():
    install, uninstall = template("install.sh"), template("uninstall.sh")
    for name in ("install.sh", "uninstall.sh", "install.ps1", "uninstall.ps1", "README.txt"):
        text = template(name)
        for gone in ("SYNTRAF_DATA_DIR", "rebase_config", "migrate_app_data", "Move-AppDataToDataDir", "Protect-CryptoDir"):
            assert gone not in text, f"{gone} dans {name}"
    assert "run-syntraf" not in uninstall and "run-syntraf" in install
    assert not (TEMPLATES / "rebase_config.py").exists()
    assert "rebase_config" not in (REPO / "packaging" / "build_packages.py").read_text(encoding="utf-8")


def test_install_sh_preserves_before_erasing_and_restores_after_copying():
    text = template("install.sh")
    order = [text.index(x) for x in ('preserve_app_data "$PREFIX"\n', 'rm -rf "$PREFIX/app"\n',
                                     'cp -R "$HERE/payload/app" "$PREFIX/app"\n', 'restore_app_data "$PREFIX"\n')]
    assert order == sorted(order)
    assert text.count('rm -rf "$PREFIX/app"') == 1
    uninstall = template("uninstall.sh")
    assert 0 < uninstall.index('preserve_app_data "$PREFIX"\n') < uninstall.index('remove_prefix_keeping_preserved "$PREFIX"\n')
    assert uninstall.count("rm -rf \"$PREFIX\"") == 1                     # --purge seulement


def test_install_and_uninstall_share_the_conflict_rule_and_no_longer_use_the_data_directory():
    def preserve(text):
        return text[text.index("preserve_app_data() {"):text.index("\n}\n", text.index("preserve_app_data() {"))]
    assert preserve(template("install.sh")) == preserve(template("uninstall.sh"))
    assert ".old-" in preserve(template("install.sh"))
    for name in ("install.sh", "uninstall.sh", "install.ps1", "uninstall.ps1", "README.txt"):
        text = template(name)
        for gone in ("syntraf-app-data", "adopt_saved_app_data", "Restore-SavedAppData", "Protect-AppDataDir", "Get-TreeSize"):
            assert gone not in text, f"{gone} dans {name}"
    assert "syntraf-app-data" not in (REPO / "lib" / "st_global.py").read_text(encoding="utf-8")


# ===================================================================== 4 bis. lot 46 : marqueur d'installation interrompue,
# préfixe lien symbolique, .syntraf-preserved qui n'est pas un dossier, anciennes copies

def sh_interrupted():
    """install.sh jusqu'à la copie du nouveau code, sans la remise en place : l'installation s'arrête là."""
    return sh_step(install_sh_functions() + "\n" + install_sh_sequence().replace('restore_app_data "$PREFIX"\n', ""))


def test_an_install_interrupted_between_the_shelter_and_the_restore_gives_back_the_approved_identity():
    """Audit 45 (t2.sh) : le service redémarre une app sans crypto, qui crée ID2 ; à la réinstallation, c'est
    l'identité approuvée ID1 (mise à l'abri) qui doit gagner, ID2 étant écartée en .old-*, jamais effacée."""
    script = SH_BASE + r"""
make_old_app ID1
""" + sh_interrupted() + r"""
echo "rc1=$rc"
echo "marker1=$(test -e "$PREFIX/.syntraf-preserved/.install-in-progress" && echo yes || echo no)"
make_identity "$APP" ID2                      # le service redémarre : nouvelle identité dans la nouvelle app
""" + reinstall_step() + r"""
show
echo "old=$(cat "$PREFIX"/.syntraf-preserved/crypto.old-*/__KEY__ 2>/dev/null || echo none)"
echo "old_paths=$(cat "$PREFIX"/.syntraf-preserved/paths.json.old-* 2>/dev/null || echo none)"
echo "marker2=$(test -e "$PREFIX/.syntraf-preserved/.install-in-progress" && echo yes || echo no)"
""".replace("__KEY__", KEY)
    for out in run_sh(script):
        got = parse(out)
        assert got["rc1"] == "0" and got["marker1"] == "yes", out
        assert got["rc"] == "0", out
        assert (got["key"], got["paths"], got["reach"], got["code"]) == ("ID1-KEY", "ID1-PATHS", "ID1-REACH", "NEW-CODE")
        assert (got["old"], got["old_paths"]) == ("ID2-KEY", "ID2-PATHS")          # l'identité née du redémarrage est gardée
        assert got["marker2"] == "no" and "Attention" in got["msg"]
        assert "nciennes copies écartées : " in got["msg"] and "crypto.old-" in got["msg"]
        assert "à supprimer à la main si inutiles" in got["msg"]


def test_a_normal_reinstall_leaves_no_marker_and_the_element_in_service_still_wins_without_one():
    script = SH_BASE + r"""
make_old_app FRESH
mkdir -p "$PREFIX/.syntraf-preserved"; make_identity "$PREFIX/.syntraf-preserved" ORIGINAL
""" + reinstall_step() + r"""
show
echo "marker=$(test -e "$PREFIX/.syntraf-preserved/.install-in-progress" && echo yes || echo no)"
make_old_app SECOND
""" + reinstall_step() + r"""
echo "marker_b=$(test -e "$PREFIX/.syntraf-preserved/.install-in-progress" && echo yes || echo no)"
echo "keep_b=$(test -e "$PREFIX/.syntraf-preserved" && echo yes || echo no)"
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] == "0" and (got["key"], got["marker"]) == ("FRESH-KEY", "no"), out
        assert got["marker_b"] == "no" and got["keep_b"] == "yes", out             # les .old-* gardent le dossier, sans marqueur


def test_uninstall_finding_the_marker_keeps_the_preserved_identity_and_lists_the_old_copies():
    script = uninstall_script(r"""
make_old_app ID2
K=$P/.syntraf-preserved
mkdir -p $K; make_identity $K ID1; : > $K/.install-in-progress
sh /w/pkg/uninstall.sh > /w/o 2>&1
echo "msg=$(tr '\n' '|' < /w/o)"
echo "kept=$(cat $K/crypto/__KEY__)"
echo "kept_paths=$(cat $K/paths.json)"
echo "old=$(cat $K/crypto.old-*/__KEY__)"
echo "marker=$(test -e $K/.install-in-progress && echo yes || echo no)"
echo "keep_content=$(ls -A $K | sed 's/\.old-[0-9-]*$/.old/' | sort | tr '\n' ' ')"
""".replace("__KEY__", KEY))
    for out in run_in_throwaway(script):
        got = parse(out)
        assert (got["kept"], got["kept_paths"], got["old"], got["marker"]) == ("ID1-KEY", "ID1-PATHS", "ID2-KEY", "no"), out
        assert got["keep_content"].split() == ["crypto", "crypto.old", "paths.json", "paths.json.old", "reachability.json",
                                               "reachability.json.old"]
        assert "nciennes copies écartées : " in got["msg"] and "crypto.old-" in got["msg"]
        assert "à supprimer à la main si inutiles" in got["msg"]


def test_uninstall_through_a_symlinked_prefix_removes_everything_but_the_preserved_folder():
    """Audit 45 : `find "$1"` ne descend pas dans un point de départ qui est un lien : app/ et python/ restaient."""
    script = uninstall_script(r"""
make_old_app OLD
mkdir -p $P/python/bin $P/bin; echo py > $P/python/bin/python3
mkdir -p /srv/sibling; echo s > /srv/sibling/f
rm -rf /srv/real; mv $P /srv/real; ln -s /srv/real $P
K=$P/.syntraf-preserved
last=$(sh /w/pkg/uninstall.sh 2>&1 | tail -1)
echo "last=$last"
echo "real_content=$(ls -A /srv/real | tr '\n' ' ')"
echo "kept=$(cat $K/crypto/__KEY__)"
echo "sibling=$(cat /srv/sibling/f)"
echo "real_still=$(test -d /srv/real && echo yes || echo no)"
""".replace("__KEY__", KEY))
    for out in run_in_throwaway(script):
        got = parse(out)
        assert got["real_content"].strip() == ".syntraf-preserved", out
        assert got["last"] == LAST_KEPT and got["kept"] == "OLD-KEY", out
        assert got["sibling"] == "s" and got["real_still"] == "yes"             # rien au-delà du préfixe n'est touché


def test_a_preserved_entry_that_is_not_a_folder_stops_the_uninstall_before_anything_is_removed():
    script = uninstall_script(r"""
mkdir -p /fakebin /etc/init.d /srv/elsewhere
for c in rc-service rc-update; do printf '#!/bin/sh\necho "$0 $*" >> /calls\n' > /fakebin/$c; chmod +x /fakebin/$c; done
try() {
    label=$1
    rm -rf "$P"; rm -f /calls; mkdir -p "$P"
    make_old_app OLD; echo init > /etc/init.d/syntraf-probe
    case $label in file) echo junk > $P/.syntraf-preserved ;; link) ln -s /srv/elsewhere $P/.syntraf-preserved ;; esac
    rc=0; PATH=/fakebin:$PATH sh /w/pkg/uninstall.sh > /w/o 2>&1 || rc=$?
    echo "${label}_rc=$rc"
    echo "${label}_msg=$(tr '\n' '|' < /w/o)"
    echo "${label}_calls=$(test -e /calls && wc -l < /calls | tr -d ' ' || echo 0)"
    echo "${label}_init=$(test -e /etc/init.d/syntraf-probe && echo yes || echo no)"
    echo "${label}_key=$(cat $APP/crypto/__KEY__ 2>/dev/null || echo none)"
    echo "${label}_code=$(cat $APP/syntraf.py 2>/dev/null || echo none)"
    echo "${label}_elsewhere=$(ls -A /srv/elsewhere | wc -l | tr -d ' ')"
}
try file; try link
""".replace("__KEY__", KEY))
    for out in run_in_throwaway(script):
        got = parse(out)
        for label in ("file", "link"):
            assert got[f"{label}_rc"] != "0", out
            assert ".syntraf-preserved" in got[f"{label}_msg"], out
            assert got[f"{label}_calls"] == "0" and got[f"{label}_init"] == "yes", out      # services non retirés
            assert (got[f"{label}_key"], got[f"{label}_code"]) == ("OLD-KEY", "OLD-CODE"), out  # rien n'est supprimé
            assert got[f"{label}_elsewhere"] == "0"


def test_install_refuses_a_preserved_entry_that_is_not_a_folder_before_stopping_the_services():
    script = SH_BASE + r"""
make_old_app OLD
echo junk > "$PREFIX/.syntraf-preserved"
""" + sh_step(install_sh_functions() + '\ncheck_preserved_dir "$PREFIX"\npreserve_app_data "$PREFIX"\nrm -rf "$PREFIX/app"\n') + r"""
show
"""
    for out in run_sh(script):
        got = parse(out)
        assert got["rc"] != "0" and ".syntraf-preserved" in got["msg"], out
        assert (got["key"], got["code"]) == ("OLD-KEY", "OLD-CODE"), out
    text = template("install.sh")
    assert 0 < text.index('check_preserved_dir "$PREFIX"\n') < text.index('for c in $COMPONENTS; do service_stop "$c"')
    uninstall = template("uninstall.sh")
    assert 0 < uninstall.index('check_preserved_dir "$PREFIX"') < uninstall.index("launchctl") < uninstall.index('preserve_app_data "$PREFIX"\n')


# ===================================================================== 5. préservation, en PowerShell (Windows)

def powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


def is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


PS_ONLY = pytest.mark.skipif(os.name != "nt" or not powershell(), reason="PowerShell sous Windows")
# icacls /inheritance:r ne laisse l'accès qu'aux administrateurs et à SYSTEM : ce test doit tourner élevé
PS_ADMIN = pytest.mark.skipif(os.name != "nt" or not powershell() or not is_admin(),
                              reason="PowerShell sous Windows, session administrateur")


def ps_functions(script, names):
    """Texte des fonctions PowerShell demandées (sur une ligne ou jusqu'à l'accolade fermante en colonne 0)."""
    lines = template(script).split("\n")
    out = []
    for name in names:
        start = next((i for i, line in enumerate(lines) if line.startswith(f"function {name} ") or line.startswith(f"function {name}(")), None)
        assert start is not None, f"fonction {name} absente de {script}"
        end = start if lines[start].rstrip().endswith("}") else next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
        out.append("\n".join(lines[start:end + 1]))
    return "\n".join(out) + "\n"


def run_ps(tmp_path, body, timeout=240):
    script = tmp_path / "run.ps1"
    script.write_text(body, encoding="utf-8-sig")   # BOM : Windows PowerShell 5.1 lit sinon les accents en ANSI
    out = subprocess.run([powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                         capture_output=True, text=True, timeout=timeout)
    assert out.returncode == 0, out.stdout[-1500:] + out.stderr[-1500:]
    return out.stdout


PS_SIDS = r"""
function Get-Sids($p) { (Get-Acl -LiteralPath $p).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique }
function Make-Identity($dir, $tag) {
    New-Item -ItemType Directory -Force "$dir\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY" | Out-Null
    Set-Content "$dir\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" "$tag-KEY"
    Set-Content "$dir\paths.json" "$tag-PATHS"
    Set-Content "$dir\reachability.json" "$tag-REACH"
}
function Show-App($app) {
    "key=" + $(if (Test-Path "$app\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem") { (Get-Content "$app\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" -Raw).Trim() } else { "none" })
    "paths=" + $(if (Test-Path "$app\paths.json") { (Get-Content "$app\paths.json" -Raw).Trim() } else { "none" })
    "reach=" + $(if (Test-Path "$app\reachability.json") { (Get-Content "$app\reachability.json" -Raw).Trim() } else { "none" })
    "code=" + $(if (Test-Path "$app\syntraf.py") { (Get-Content "$app\syntraf.py" -Raw).Trim() } else { "none" })
}
"""
PS_INSTALL_FUNCS = ("Get-AppDataItems", "Save-AppData", "Restore-AppData")


def ps_prefix(tmp_path, funcs_text):
    func = tmp_path / "func.ps1"
    func.write_text(funcs_text, encoding="utf-8-sig")
    return (PS_SIDS + f'$ErrorActionPreference = "Stop"\n. "{func}"\n$w = "{tmp_path / "w"}"\n'
            '$prefix = "$w\\Program Files\\SYNTRAF\\probe"; $app = "$prefix\\app"; $data = "$w\\ProgramData\\SYNTRAF\\probe"\n'
            'New-Item -ItemType Directory -Force $app, $data | Out-Null\n'
            'function New-Code { Remove-Item -Recurse -Force $app -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $app | Out-Null; Set-Content "$app\\syntraf.py" "NEW-CODE" }\n'
            'Set-Content "$app\\syntraf.py" "OLD-CODE"\n')


@PS_ONLY
def test_powershell_reinstall_keeps_the_identity_by_renaming_it(tmp_path):
    body = ps_prefix(tmp_path, ps_functions("install.ps1", PS_INSTALL_FUNCS)) + r"""
Make-Identity $app OLD
icacls "$app\crypto" /grant "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Null      # un droit qu'une copie ne reporterait pas
$sddl = (Get-Acl "$app\crypto").Sddl; $ticks = (Get-Item "$app\crypto").CreationTime.Ticks
# réinstallation, comme install.ps1 : à l'abri, effacement, nouveau code, remise
Save-AppData $prefix
Remove-Item -Recurse -Force $app
New-Code
Restore-AppData $prefix
Show-App $app
"keep=" + (Test-Path "$prefix\.syntraf-preserved")
"same_acl=" + ((Get-Acl "$app\crypto").Sddl -eq $sddl)
"same_object=" + ((Get-Item "$app\crypto").CreationTime.Ticks -eq $ticks)
"""
    got = parse(run_ps(tmp_path, body))
    assert (got["key"], got["paths"], got["reach"], got["code"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "NEW-CODE")
    assert got["keep"] == "False" and got["same_acl"] == "True" and got["same_object"] == "True"


@PS_ONLY
def test_powershell_interrupted_reinstall_is_resumed_and_nothing_is_overwritten(tmp_path):
    body = ps_prefix(tmp_path, ps_functions("install.ps1", PS_INSTALL_FUNCS)) + r"""
$keep = "$prefix\.syntraf-preserved"
# 1) interrompue après la mise à l'abri : app effacé, tout est à l'abri
Make-Identity $app ORIGINAL
Save-AppData $prefix; Remove-Item -Recurse -Force $app; New-Code
Restore-AppData $prefix
"one_" + ((Show-App $app) -join ";") + ";keep=" + (Test-Path $keep)
# 2) interrompue en cours de route : crypto à l'abri, paths.json encore dans app
Remove-Item -Recurse -Force $app; New-Code; Make-Identity $app SECOND
New-Item -ItemType Directory $keep | Out-Null; Move-Item "$app\crypto" "$keep\crypto"
Save-AppData $prefix; Remove-Item -Recurse -Force $app; New-Code; Restore-AppData $prefix
"two_" + ((Show-App $app) -join ";") + ";keep=" + (Test-Path $keep)
# 3) un élément des deux côtés : celui d'app (en service) gagne, l'autre est écarté en .old-*, le dossier est gardé
Remove-Item -Recurse -Force $app; New-Code; Make-Identity $app FRESH
New-Item -ItemType Directory $keep | Out-Null; Make-Identity $keep ORIGINAL
Save-AppData $prefix 3>$null; Remove-Item -Recurse -Force $app; New-Code; Restore-AppData $prefix
"three_" + ((Show-App $app) -join ";") + ";keep=" + (Test-Path $keep)
"aside=" + (Get-Content (Get-ChildItem $keep -Directory -Filter "crypto.old-*" | Select-Object -First 1 | ForEach-Object { "$($_.FullName)\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" }) -Raw).Trim()
"aside_paths=" + (Get-Content (Get-ChildItem $keep -Filter "paths.json.old-*" | Select-Object -First 1).FullName -Raw).Trim()
# 4) l'élément est déjà dans le nouveau code : jamais écrasé, l'élément conservé reste, le dossier aussi
Remove-Item -Recurse -Force $app, $keep; New-Code; Make-Identity $app MINE
Save-AppData $prefix; Remove-Item -Recurse -Force $app; New-Code
New-Item -ItemType Directory "$app\crypto" | Out-Null; Set-Content "$app\crypto\x.pem" "FROM-PACKAGE"
Restore-AppData $prefix 3>$null
"pkg=" + (Get-Content "$app\crypto\x.pem" -Raw).Trim()
"kept=" + (Get-Content "$keep\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" -Raw).Trim()
"paths4=" + (Get-Content "$app\paths.json" -Raw).Trim()
"""
    out = run_ps(tmp_path, body)
    lines = {m.group(1): m.group(2) for m in re.finditer(r"^(one|two|three)_(.*)$", out, re.M)}
    assert lines["one"] == "key=ORIGINAL-KEY;paths=ORIGINAL-PATHS;reach=ORIGINAL-REACH;code=NEW-CODE;keep=False"
    assert lines["two"] == "key=SECOND-KEY;paths=SECOND-PATHS;reach=SECOND-REACH;code=NEW-CODE;keep=False"
    assert lines["three"] == "key=FRESH-KEY;paths=FRESH-PATHS;reach=FRESH-REACH;code=NEW-CODE;keep=True"
    got = parse(out)
    assert (got["aside"], got["aside_paths"]) == ("ORIGINAL-KEY", "ORIGINAL-PATHS")
    assert (got["pkg"], got["kept"], got["paths4"]) == ("FROM-PACKAGE", "MINE-KEY", "MINE-PATHS")


UNINSTALL_PS_FUNCS = ("Get-AppDataItems", "Save-AppData", "Remove-PrefixKeepingPreserved")


@PS_ONLY
def test_powershell_uninstall_renames_the_identity_aside_with_its_protected_acl_and_the_next_install_restores_it(tmp_path):
    uninstall = ps_functions("uninstall.ps1", UNINSTALL_PS_FUNCS)
    install = ps_functions("install.ps1", ("Restore-AppData",))
    body = ps_prefix(tmp_path, uninstall + install) + r"""
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls "$w\Program Files" /grant "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Null      # <préfixe> hérite : Utilisateurs en lecture, comme C:\Program Files
Make-Identity $app OLD
# l'identité est protégée (administrateurs, SYSTEM, et l'utilisateur courant pour ne pas s'enfermer dehors) : héritage coupé
icacls "$app\crypto" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${me}:(OI)(CI)F" | Out-Null
$key = "crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem"
$before = (Get-Sids "$app\crypto") -join ","; $before_key = (Get-Sids "$app\$key") -join ","
$sddl = (Get-Acl "$app\crypto").Sddl; $ticks = (Get-Item "$app\crypto").CreationTime.Ticks
"sids_before=$before"; "sids_key_before=$before_key"
Set-Content "$app\autre.txt" "pas une donnée"
# désinstallation sans -Purge
Save-AppData $prefix
Remove-PrefixKeepingPreserved $prefix
$keep = "$prefix\.syntraf-preserved"
"prefix_content=" + ((Get-ChildItem $prefix -Force | ForEach-Object Name) -join ",")
"keep_content=" + ((Get-ChildItem $keep -Force | ForEach-Object Name | Sort-Object) -join ",")
"sids_kept=" + ((Get-Sids "$keep\crypto") -join ",")
"sids_key_kept=" + ((Get-Sids "$keep\$key") -join ",")
"data_content=" + @(Get-ChildItem $data -Force).Count
# réinstallation
New-Code
Restore-AppData $prefix
Show-App $app
"keep_after=" + (Test-Path $keep)
"sids_after=" + ((Get-Sids "$app\crypto") -join ",")
"sids_key_after=" + ((Get-Sids "$app\$key") -join ",")
"same_acl=" + ((Get-Acl "$app\crypto").Sddl -eq $sddl)
"same_object=" + ((Get-Item "$app\crypto").CreationTime.Ticks -eq $ticks)
"""
    got = parse(run_ps(tmp_path, body))
    assert got["prefix_content"] == ".syntraf-preserved"                 # le reste de <préfixe> est supprimé
    assert got["keep_content"] == "crypto,paths.json,reachability.json" and got["data_content"] == "0"
    assert got["keep_after"] == "False"
    assert (got["key"], got["paths"], got["reach"], got["code"]) == ("OLD-KEY", "OLD-PATHS", "OLD-REACH", "NEW-CODE")
    assert got["same_acl"] == "True" and got["same_object"] == "True"
    for name in ("sids_kept", "sids_key_kept", "sids_after", "sids_key_after"):
        want = got["sids_before"] if name in ("sids_kept", "sids_after") else got["sids_key_before"]
        assert got[name] == want, f"{name}: {got[name]} != {want}"
        sids = got[name].split(",")
        # ni Utilisateurs (S-1-5-32-545), ni Everyone (S-1-1-0), ni Utilisateurs authentifiés (S-1-5-11)
        assert not {"S-1-5-32-545", "S-1-1-0", "S-1-5-11"} & set(sids), f"{name}: {got[name]}"
        assert {"S-1-5-18", "S-1-5-32-544"} <= set(sids)


@PS_ONLY
def test_powershell_conflict_rule_and_rollback_to_an_older_package(tmp_path):
    uninstall = ps_functions("uninstall.ps1", UNINSTALL_PS_FUNCS)
    install = ps_functions("install.ps1", ("Restore-AppData",))
    body = ps_prefix(tmp_path, uninstall + install) + r"""
$keep = "$prefix\.syntraf-preserved"
$keyrel = "CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem"
# conflit à la désinstallation : app (FRESH) est en service et gagne ; ORIGINAL est écarté en .old-*, jamais effacé
Make-Identity $app FRESH
New-Item -ItemType Directory $keep | Out-Null; Make-Identity $keep ORIGINAL
Save-AppData $prefix 3>$null; Remove-PrefixKeepingPreserved $prefix
"kept=" + (Get-Content "$keep\crypto\$keyrel" -Raw).Trim()
"old=" + (Get-Content (Get-ChildItem $keep -Directory -Filter "crypto.old-*" | Select-Object -First 1 | ForEach-Object { "$($_.FullName)\$keyrel" }) -Raw).Trim()
"old_paths=" + (Get-Content (Get-ChildItem $keep -Filter "paths.json.old-*" | Select-Object -First 1).FullName -Raw).Trim()
"keep_count=" + @(Get-ChildItem $keep -Force).Count
New-Code; Restore-AppData $prefix 3>$null
"one_" + ((Show-App $app) -join ";") + ";keep=" + (Test-Path $keep)
"keep_after=" + @(Get-ChildItem $keep -Force).Count
# retour arrière : identité X désinstallée ; un package antérieur ignore .syntraf-preserved et crée Y ; l'identité qui revient est Y
Remove-Item -Recurse -Force $app, $keep; New-Code; Make-Identity $app X
Save-AppData $prefix; Remove-PrefixKeepingPreserved $prefix
New-Code; Make-Identity $app Y
Save-AppData $prefix 3>$null; Remove-PrefixKeepingPreserved $prefix
New-Code; Restore-AppData $prefix 3>$null
"two_" + ((Show-App $app) -join ";") + ";keep=" + (Test-Path $keep)
"x_old=" + (Get-Content (Get-ChildItem $keep -Directory -Filter "crypto.old-*" | Select-Object -First 1 | ForEach-Object { "$($_.FullName)\$keyrel" }) -Raw).Trim()
# rien à garder : <préfixe> disparaît entièrement
Remove-Item -Recurse -Force $keep; Remove-Item -Recurse -Force $app; New-Item -ItemType Directory $app | Out-Null; Set-Content "$app\syntraf.py" "x"
Save-AppData $prefix; Remove-PrefixKeepingPreserved $prefix
"prefix_gone=" + (-not (Test-Path $prefix))
"""
    out = run_ps(tmp_path, body)
    lines = {m.group(1): m.group(2) for m in re.finditer(r"^(one|two)_(.*)$", out, re.M)}
    got = parse(out)
    assert (got["kept"], got["old"], got["old_paths"], got["keep_count"]) == ("FRESH-KEY", "ORIGINAL-KEY", "ORIGINAL-PATHS", "6")
    assert lines["one"] == "key=FRESH-KEY;paths=FRESH-PATHS;reach=FRESH-REACH;code=NEW-CODE;keep=True" and got["keep_after"] == "3"
    assert lines["two"] == "key=Y-KEY;paths=Y-PATHS;reach=Y-REACH;code=NEW-CODE;keep=True" and got["x_old"] == "X-KEY"
    assert got["prefix_gone"] == "True"


@PS_ONLY
def test_powershell_install_interrupted_after_the_shelter_gives_back_the_approved_identity(tmp_path):
    funcs = ps_functions("install.ps1", PS_INSTALL_FUNCS + ("Set-InstallInProgress", "Show-OldCopies"))
    body = ps_prefix(tmp_path, funcs) + r"""
$keep = "$prefix\.syntraf-preserved"
Make-Identity $app ID1
# installation interrompue : mise à l'abri, marqueur, effacement, nouveau code, puis plus rien
Save-AppData $prefix; Set-InstallInProgress $prefix; Remove-Item -Recurse -Force $app; New-Code
"marker1=" + (Test-Path "$keep\.install-in-progress")
Make-Identity $app ID2                                   # le service redémarre : nouvelle identité
# réinstallation complète
Save-AppData $prefix 3>$null; Set-InstallInProgress $prefix; Remove-Item -Recurse -Force $app; New-Code; Restore-AppData $prefix 3>$null
Show-App $app
"old=" + (Get-Content (Get-ChildItem $keep -Directory -Filter "crypto.old-*" | Select-Object -First 1 | ForEach-Object { "$($_.FullName)\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" }) -Raw).Trim()
"marker2=" + (Test-Path "$keep\.install-in-progress")
"notice=" + ((Show-OldCopies $prefix 6>&1) -join "|")
# sans marqueur, l'élément en service (app) gagne toujours
Remove-Item -Recurse -Force $app, $keep; New-Code; Make-Identity $app FRESH
New-Item -ItemType Directory $keep | Out-Null; Make-Identity $keep ORIGINAL
Save-AppData $prefix 3>$null; Remove-Item -Recurse -Force $app; New-Code; Restore-AppData $prefix 3>$null
"nomarker_" + ((Show-App $app) -join ";")
"""
    out = run_ps(tmp_path, body)
    got = parse(out)
    assert got["marker1"] == "True" and got["marker2"] == "False"
    assert (got["key"], got["paths"], got["reach"], got["code"]) == ("ID1-KEY", "ID1-PATHS", "ID1-REACH", "NEW-CODE")
    assert got["old"] == "ID2-KEY"
    # (accents non comparés : la sortie de PowerShell est relue dans l'encodage de la console)
    assert "nciennes copies " in got["notice"] and "crypto.old-" in got["notice"]
    assert "la main si inutiles" in got["notice"]
    assert "nomarker_key=FRESH-KEY;paths=FRESH-PATHS;reach=FRESH-REACH;code=NEW-CODE" in out


@PS_ONLY
def test_powershell_uninstall_finding_the_marker_keeps_the_preserved_identity(tmp_path):
    uninstall = ps_functions("uninstall.ps1", UNINSTALL_PS_FUNCS + ("Clear-InstallInProgress",))
    body = ps_prefix(tmp_path, uninstall) + r"""
$keep = "$prefix\.syntraf-preserved"
Make-Identity $app ID2
New-Item -ItemType Directory $keep | Out-Null; Make-Identity $keep ID1; New-Item -ItemType File "$keep\.install-in-progress" | Out-Null
Save-AppData $prefix 3>$null; Clear-InstallInProgress $prefix; Remove-PrefixKeepingPreserved $prefix
"kept=" + (Get-Content "$keep\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" -Raw).Trim()
"old=" + (Get-Content (Get-ChildItem $keep -Directory -Filter "crypto.old-*" | Select-Object -First 1 | ForEach-Object { "$($_.FullName)\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" }) -Raw).Trim()
"marker=" + (Test-Path "$keep\.install-in-progress")
"""
    got = parse(run_ps(tmp_path, body))
    assert (got["kept"], got["old"], got["marker"]) == ("ID1-KEY", "ID2-KEY", "False")


@PS_ONLY
def test_powershell_a_preserved_entry_that_is_not_a_folder_stops_before_anything_is_removed(tmp_path):
    for name in ("install.ps1", "uninstall.ps1"):
        sub = tmp_path / name.split(".")[0]
        sub.mkdir()
        body = ps_prefix(sub, ps_functions(name, ("Assert-PreservedDirectory",))) + r"""
Make-Identity $app OLD
Set-Content "$prefix\.syntraf-preserved" "junk"
$stopped = $false; $msg = ""
try { Assert-PreservedDirectory $prefix } catch { $stopped = $true; $msg = $_.Exception.Message }
"stopped=$stopped"; "msg=$msg"
"key=" + (Get-Content "$app\crypto\CLIENT_X509_SELFSIGNED_DIRECTORY\private_key_client.pem" -Raw).Trim()
Remove-Item -Force "$prefix\.syntraf-preserved"
New-Item -ItemType Directory "$prefix\.syntraf-preserved" | Out-Null
$ok = $true; try { Assert-PreservedDirectory $prefix } catch { $ok = $false }
"dir_ok=$ok"
"""
        got = parse(run_ps(sub, body))
        assert got["stopped"] == "True" and ".syntraf-preserved" in got["msg"] and got["key"] == "OLD-KEY", name
        assert got["dir_ok"] == "True", name
    install, uninstall = template("install.ps1"), template("uninstall.ps1")
    assert ps_functions("install.ps1", ("Assert-PreservedDirectory",)) == ps_functions("uninstall.ps1", ("Assert-PreservedDirectory",))
    # W3 : l'arrêt (Stop-ScheduledTask…) est dans Stop-BeforeReplacement, appelée après la vérification
    assert 0 < install.index("Assert-PreservedDirectory $Prefix\n") < install.index("Stop-BeforeReplacement -TaskNames")
    assert uninstall.index("Assert-PreservedDirectory $Prefix") < uninstall.index("Stop-ScheduledTask")


def test_powershell_scripts_order_and_shared_definitions():
    install = template("install.ps1")
    order = [install.index(x) for x in ("Save-AppData $Prefix\n", 'Remove-Item -Recurse -Force "$Prefix\\app" }\n',
                                        'Copy-Item -Recurse "$here\\payload\\app" "$Prefix\\app"\n', "Restore-AppData $Prefix\n")]
    assert order == sorted(order)
    uninstall = template("uninstall.ps1")
    purge = uninstall.index("if ($Purge) {")
    assert purge < uninstall.index("Save-AppData $Prefix\n") < uninstall.index("Remove-PrefixKeepingPreserved $Prefix\n")
    assert uninstall.count("Remove-Item -Recurse -Force $Prefix") == 1 and uninstall.index("Remove-Item -Recurse -Force $Prefix") < uninstall.index("Save-AppData $Prefix\n")
    for name in ("Get-AppDataItems", "Save-AppData"):                       # la règle de conflit est la même des deux côtés
        assert ps_functions("install.ps1", (name,)) == ps_functions("uninstall.ps1", (name,))
    assert ".old-" in ps_functions("install.ps1", ("Save-AppData",))
    assert ("Gardé : $DataDir ; identité et état gardés dans $Prefix\\.syntraf-preserved, remis en place par la prochaine "
            "installation ; -Purge pour tout effacer.") in uninstall


def test_the_installer_scripts_keep_their_line_endings():
    for name in ("install.sh", "uninstall.sh"):
        assert b"\r" not in (TEMPLATES / name).read_bytes()
    for name in ("install.ps1", "uninstall.ps1"):
        data = (TEMPLATES / name).read_bytes()
        assert data.count(b"\r\n") == data.count(b"\n")
