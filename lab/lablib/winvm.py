"""Pilotage de la VM Windows du lab (W11_LTSC_LAB, sonde W11_LAB) depuis le PC, par SSH avec la clé du lab.

Chaque commande est un script PowerShell passé en -EncodedCommand (UTF-16LE en base64) : ni guillemets ni barres
obliques inverses à échapper. Les copies passent par scp. Chaque appel a un délai : une VM éteinte ou un SSH qui pend
donne une WinVMError, jamais un blocage. Le démarrage et l'arrêt de la VM ne se font pas ici (API TrueNAS, accord de
l'utilisateur).
"""
import base64
import json
import socket
import subprocess
import time
from pathlib import Path

from lablib import topology

VM_HOST = topology.WIN_VM_IP
VM_USER = "lb"
KEY = Path.home() / ".ssh" / "w11_ltsc_lab_ed25519"
# Second compte, standard (sans droits d'administrateur), pour install.ps1 -User (scénario w2) ; ouvert par une tâche
# planifiée ponctuelle (run_as_user), pas par SSH : par clé, un compte standard reçoit un jeton S4U que WMI refuse
USER_ACCOUNT = "syntraf_user"
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
# Sortie en UTF-8, sans barre de progression (sinon PowerShell l'écrit en CLIXML sur stderr)
PREAMBLE = ("[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; "
            "$ErrorActionPreference = 'Stop'\n")


class WinVMError(RuntimeError):
    pass


def reachable(timeout: float = 1.0, host: str = VM_HOST, port: int = 22) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def encode_ps(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _ssh(user: str, key: Path) -> list[str]:
    return ["ssh", "-i", str(key), *SSH_OPTS, f"{user}@{VM_HOST}"]


def run(script: str, timeout: float = 120, user: str = VM_USER, key: Path = KEY) -> subprocess.CompletedProcess:
    argv = _ssh(user, key) + ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                              "-EncodedCommand", encode_ps(PREAMBLE + script)]
    try:
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise WinVMError(f"VM : délai de {timeout:.0f} s dépassé") from exc


def ps(script: str, **kw) -> str:
    """Lance script dans la VM et rend sa sortie ; WinVMError si PowerShell échoue."""
    r = run(script, **kw)
    if r.returncode != 0:
        raise WinVMError(f"VM : code {r.returncode} : {(r.stderr or r.stdout).strip()[-2000:]}")
    return r.stdout


def wait_responsive(timeout_s: float, probe_timeout: float = 30, interval_s: float = 5, *,
                    sleep=time.sleep, clock=time.monotonic) -> None:
    """Attend qu'une commande PowerShell aboutisse dans la VM (au démarrage de Windows, SSH répond bien avant que
    PowerShell soit utilisable : plusieurs minutes de lenteur). WinVMError au bout de timeout_s, avec la dernière erreur."""
    deadline = clock() + timeout_s
    last = None
    while True:
        try:
            if ps("'ok'", timeout=probe_timeout).strip() == "ok":
                return
            last = "réponse inattendue"
        except WinVMError as exc:
            last = str(exc)
        if clock() + interval_s > deadline:
            raise WinVMError(f"VM : PowerShell ne répond pas après {timeout_s:.0f} s ({last})")
        sleep(interval_s)


def retry(action, attempts: int = 4, delay_s: float = 15, *, sleep=time.sleep):
    """ACTION() réessayée sur WinVMError (VM encore lente) ; la dernière erreur est remontée telle quelle, donc une VM
    réellement injoignable échoue après attempts essais, jamais silencieusement."""
    for attempt in range(1, attempts + 1):
        try:
            return action()
        except WinVMError:
            if attempt == attempts:
                raise
            sleep(delay_s)


def _scp(src: str, dst: str, timeout: float, key: Path) -> None:
    argv = ["scp", "-i", str(key), *SSH_OPTS, "-q", src, dst]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise WinVMError(f"scp : délai de {timeout:.0f} s dépassé") from exc
    if r.returncode != 0:
        raise WinVMError(f"scp : code {r.returncode} : {r.stderr.strip()}")


def put(local: Path, remote: str, timeout: float = 600, user: str = VM_USER, key: Path = KEY) -> None:
    """Copie local vers remote (chemin Windows de la VM, ex. C:/SYNTRAF-tests/x.zip)."""
    _scp(str(local), f"{user}@{VM_HOST}:{remote.replace(chr(92), '/')}", timeout, key)


def get(remote: str, local: Path, timeout: float = 600, user: str = VM_USER, key: Path = KEY) -> None:
    _scp(f"{user}@{VM_HOST}:{remote.replace(chr(92), '/')}", str(local), timeout, key)


def clock_skew_s() -> float:
    """Heure de la VM moins celle du PC (s). PowerShell lit l'heure à la toute fin de l'appel (après la connexion SSH
    et son propre démarrage, plusieurs secondes) : comparée à la fin de l'appel, pas au milieu de l'aller-retour."""
    vm_ms = int(ps("[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()", timeout=30).strip())
    return vm_ms / 1000 - time.time()


def sync_clock(poll_s: int = 60) -> None:
    """Synchronisation de l'heure de la VM : toutes les poll_s secondes (la VM dérive d'environ 1,5 s en 17 min, au-delà
    de la limite de 1 s du diagnostic), puis tout de suite."""
    ps(f"""
Set-Service w32time -StartupType Automatic; Start-Service w32time
$key = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\W32Time\\TimeProviders\\NtpClient'
if ((Get-ItemProperty $key).SpecialPollInterval -ne {poll_s}) {{
    Set-ItemProperty $key -Name SpecialPollInterval -Value {poll_s}
    w32tm /config /update | Out-Null
}}
w32tm /resync /force | Out-Null
""", timeout=90)


INSTALL_STATE_PS = r"""
$r = [ordered]@{mode = $null; base = $null; release = $null; version = $null; task = $null}
$admin = Join-Path $env:ProgramFiles 'SYNTRAF\probe\app'
$user = Get-ChildItem 'C:\Users\*\AppData\Local\Programs\SYNTRAF\probe\USER_MODE' -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (Test-Path (Join-Path $admin 'syntraf.py')) { $r.mode = 'admin'; $r.base = $admin }
elseif ($user) { $r.mode = 'user'; $r.base = Join-Path $user.DirectoryName 'app' }
if ($r.base) {
    $global = Join-Path $r.base 'lib\st_global.py'
    $state = Join-Path $r.base 'releases\state.json'
    if (Test-Path $state) {
        $r.release = (Get-Content $state -Raw | ConvertFrom-Json).current
        $rel = Join-Path $r.base ('releases\' + $r.release + '\lib\st_global.py')
        if ($r.release -and (Test-Path $rel)) { $global = $rel }
    }
    if (Test-Path $global) {
        $m = Select-String -Path $global -Pattern 'SYNTRAF_VERSION\s*=\s*"([^"]+)"' | Select-Object -First 1
        if ($m) { $r.version = $m.Matches[0].Groups[1].Value }
    }
}
$t = Get-ScheduledTask -TaskName 'SYNTRAF probe' -ErrorAction SilentlyContinue
if ($t) { $r.task = [string]$t.State }
$r | ConvertTo-Json -Compress
"""


def install_state() -> dict:
    """{mode: admin|user|None, base, release (state.json current), version, task (état de la tâche planifiée)}."""
    return json.loads(ps(INSTALL_STATE_PS, timeout=60).strip())


# --- Déploiement de la sonde -------------------------------------------------------------------------------------

REMOTE_DIR = r"C:\SYNTRAF-tests"   # paquets copiés dans la VM ; current.txt : dossier du dernier paquet extrait
FALLBACK_PACKAGES = r"C:\syntraf-install\probe"  # installation manuelle de la 0.45.428 (2026-12-15)
TASK = "SYNTRAF probe"
UID = topology.WIN_VM_UID
CONNECT_TIMEOUT_S = 180


def lab_token() -> str:
    from lablib import health
    return health.read_env()["LAB_TOKEN"]


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def remote_dir(user_mode: bool = False) -> str:
    """Dossier des paquets dans la VM : commun pour le compte administrateur, dans le profil du compte standard pour
    le mode sans admin (il doit pouvoir lire et effacer ce qui y est extrait)."""
    return rf"C:\Users\{USER_ACCOUNT}\SYNTRAF-tests" if user_mode else REMOTE_DIR


def deploy_package(zip_path: Path, uid: str = UID, user_mode: bool = False, log=print) -> str:
    """Copie le zip dans la VM, l'extrait et lance install.ps1 (par-dessus une installation existante : mise à
    niveau en place) ; en mode sans admin, install.ps1 -User sous le compte standard. Rend la sortie de
    l'installateur. Le jeton du lab est passé à install.ps1 mais jamais journalisé."""
    zip_path = Path(zip_path)
    stem = zip_path.name.removesuffix(".zip")
    base = remote_dir(user_mode)
    log(f"VM : copie de {zip_path.name}")
    ps(f"New-Item -ItemType Directory -Force -Path {_ps_quote(base)} | Out-Null", timeout=60)
    remote_zip = f"{base}\\{zip_path.name}"
    put(zip_path, remote_zip)
    pkg = f"{base}\\{stem}\\{stem}"
    ps(f"""
$pkg = {_ps_quote(pkg)}
if (Test-Path $pkg) {{ Remove-Item -Recurse -Force (Split-Path $pkg) }}
Expand-Archive -Path {_ps_quote(remote_zip)} -DestinationPath (Split-Path $pkg) -Force
Set-Content -Path {_ps_quote(base + chr(92) + "current.txt")} -Value $pkg -Encoding ASCII
""", timeout=300)
    log(f"VM : installation de {stem}{' (sans admin, ' + USER_ACCOUNT + ')' if user_mode else ''} pour {uid}")
    install = f"""
& powershell -NoProfile -ExecutionPolicy Bypass -File {_ps_quote(pkg + chr(92) + "install.ps1")} -Server {topology.LAN_HOST_IP} `
    -ServerPort {topology.CONTROL_HOST_PORT} -Token {_ps_quote(lab_token())} -Uid {_ps_quote(uid)}{" -User" if user_mode else ""}
if ($LASTEXITCODE) {{ throw "install.ps1 : code $LASTEXITCODE" }}
"""
    out = run_as_user(install) if user_mode else ps(install, timeout=900)
    log("VM : " + (out.strip().splitlines() or ["installé"])[-1])
    return out


def uninstall(purge: bool = False, user_mode: bool = False) -> str:
    """uninstall.ps1 du dernier paquet extrait (ou de l'installation manuelle) ; -User sous le compte standard."""
    flags = (" -Purge" if purge else "") + (" -User" if user_mode else "")
    current = _ps_quote(remote_dir(user_mode) + "\\current.txt")
    script = f"""
$pkg = if (Test-Path {current}) {{ (Get-Content {current} -Raw).Trim() }} else {{ $null }}
if (-not $pkg -or -not (Test-Path (Join-Path $pkg 'uninstall.ps1'))) {{
    $pkg = (Get-ChildItem {_ps_quote(FALLBACK_PACKAGES)} -Directory -ErrorAction SilentlyContinue |
        Select-Object -Last 1).FullName
}}
if (-not $pkg) {{ throw 'aucun uninstall.ps1 dans la VM' }}
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $pkg 'uninstall.ps1'){flags}
if ($LASTEXITCODE) {{ throw "uninstall.ps1 : code $LASTEXITCODE" }}
"""
    return run_as_user(script) if user_mode else ps(script, timeout=600)


def restart_probe() -> None:
    """Arrête la tâche planifiée et les processus de la sonde (admin), puis la relance."""
    ps(f"""
Stop-ScheduledTask -TaskName {_ps_quote(TASK)} -ErrorAction SilentlyContinue
$root = Join-Path $env:ProgramFiles 'SYNTRAF\\probe'
Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like "$root\\*" -or $_.CommandLine -like "*$root*" }} |
    ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}
Start-ScheduledTask -TaskName {_ps_quote(TASK)}
""", timeout=120)


def deploy_fast(root: Path, log=print) -> str:
    """Mode rapide : les fichiers de la release client de root copiés par-dessus le code en service (release
    courante du superviseur, sinon le dossier de base), puis redémarrage. Aveugle à tout ce que le paquet change."""
    import tempfile
    import zipfile
    from lablib import winpkg
    st_release = winpkg._st_release(winpkg.ROOT)
    files = st_release._included(str(root), "client")
    state = install_state()
    if state.get("mode") != "admin":
        raise WinVMError("mode rapide : aucune sonde installée en service dans la VM (lancer d'abord win deploy)")
    target = state["base"] + (f"\\releases\\{state['release']}" if state.get("release") else "")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "fast.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            for rel in files:
                z.write(Path(root) / rel, rel)
        log(f"VM : copie rapide de {len(files)} fichiers dans {target}")
        put(archive, f"{REMOTE_DIR}\\fast.zip")
    ps(f"Expand-Archive -Path {_ps_quote(REMOTE_DIR + chr(92) + 'fast.zip')} -DestinationPath {_ps_quote(target)} -Force",
       timeout=300)
    restart_probe()
    return target


def wait_connected(api, uid: str = UID, timeout: float = CONNECT_TIMEOUT_S, approve: bool = True) -> dict:
    """Attend que uid soit connectée au serveur du lab ; approuve au passage une demande de changement de clé
    (réinstallation avec -Purge). Rend sa ligne de /api/v1/updates."""
    deadline = time.time() + timeout
    while True:
        if approve and any(p.get("UID") == uid for p in api.get("/api/v1/clients/pending").get("pending", [])):
            api.post(f"/api/v1/clients/pending/{uid}/approve", {})
        row = next((c for c in api.get("/api/v1/updates")["clients"] if c["uid"] == uid), None)
        if row and row.get("connected"):
            return row
        if time.time() > deadline:
            raise WinVMError(f"{uid} non connectée au serveur du lab après {timeout:.0f} s ({row})")
        time.sleep(5)


def wait_win_flows(since, timeout: float = 180) -> None:
    """Attend que les 6 flux LAB_WIN aient chacun un point plus récent que since (datetime UTC)."""
    from lablib import health
    client = health.metrics_client()
    deadline = time.time() + timeout
    while True:
        missing = [f for f in topology.win_flows()
                   if (t := client.last_point_time(f, lookback_s=900)) is None or t <= since]
        if not missing:
            return
        if time.time() > deadline:
            raise WinVMError(f"flux LAB_WIN sans point récent après {timeout:.0f} s : {', '.join(missing)}")
        time.sleep(10)


def restore_reference(api, log=print) -> dict:
    """Remet la sonde de référence W11_LAB : paquet de l'arbre installé en service, connectée, flux repris."""
    from datetime import datetime, timezone
    from lablib import winpkg
    since = datetime.now(timezone.utc)
    if install_state().get("mode") == "user":
        uninstall(user_mode=True)
    deploy_package(winpkg.probe_zip(), log=log)
    row = wait_connected(api)
    wait_win_flows(since)
    return row


def ensure_reference(api, log=print) -> dict:
    """restore_reference seulement s'il le faut : sonde en service, connectée, avec le code de l'arbre, sur la base
    installée par le paquet de l'arbre (aucune release poussée par le serveur : après w3, la base vient du paquet publié
    précédent — ancien lanceur, ancien superviseur — même si la release poussée porte l'identifiant de l'arbre)."""
    try:
        state = install_state()
        if state.get("mode") == "admin" and state.get("task") == "Running" and not state.get("release"):
            from lablib import winpkg
            row = wait_connected(api, timeout=30, approve=False)
            if row.get("release") == winpkg.tree_release_id():
                return row
    except WinVMError:
        pass
    return restore_reference(api, log=log)


NEW_PASSWORD_PS = r"""
function New-LabPassword {
    $chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $bytes = New-Object byte[] 28
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })) + '#7a'
}
"""


def ensure_user_account(name: str = USER_ACCOUNT) -> None:
    """Compte local standard (groupe Utilisateurs, S-1-5-32-545, sans droits d'administrateur) pour install.ps1
    -User. Idempotent. Mot de passe aléatoire jamais conservé (run_as_user en tire un nouveau à chaque usage). Une
    première ouverture de session crée son profil, avant que des fichiers n'y soient copiés (un dossier
    C:\\Users\\<nom> créé avant détournerait le profil)."""
    created = ps(NEW_PASSWORD_PS + f"""
$name = {_ps_quote(name)}
if (-not (Get-LocalUser -Name {_ps_quote(name)} -ErrorAction SilentlyContinue)) {{
    New-LocalUser -Name $name -Password (ConvertTo-SecureString (New-LabPassword) -AsPlainText -Force) `
        -PasswordNeverExpires -AccountNeverExpires -Description 'SYNTRAF lab : sonde sans droits admin' | Out-Null
    'créé'
}}
if (-not (Get-LocalGroupMember -SID 'S-1-5-32-545' -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -like "*\\$name" }})) {{
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
}}
# Droit « Ouvrir une session en tant que tâche » (SeBatchLogonRight) : sans lui la tâche de run_as_user ne démarre
# jamais (résultat 267011) ; il ne donne aucun droit d'administrateur
$sid = (Get-LocalUser -Name $name).SID.Value
$dir = Join-Path $env:TEMP 'syntraf-secedit'; New-Item -ItemType Directory -Force $dir | Out-Null
$export = Join-Path $dir 'export.inf'
secedit /export /cfg $export /areas USER_RIGHTS /quiet | Out-Null
$line = (Select-String -Path $export -Pattern '^SeBatchLogonRight\\s*=\\s*(.*)$' | Select-Object -First 1)
$current = if ($line) {{ $line.Matches[0].Groups[1].Value.Trim() }} else {{ '' }}
if ($current -notmatch [regex]::Escape("*$sid")) {{
    $value = (@($current -split ',' | Where-Object {{ $_ }}) + "*$sid") -join ','
    $inf = Join-Path $dir 'batch.inf'
    Set-Content -Path $inf -Encoding Unicode -Value "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeBatchLogonRight = $value"
    secedit /configure /db (Join-Path $dir 'batch.sdb') /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
    "accordé : $value"
}} else {{ "déjà accordé" }}
Remove-Item -Recurse -Force $dir
""", timeout=120)
    if "créé" in created or not ps(f"Test-Path 'C:\\Users\\{name}'").strip().lower().startswith("true"):
        run_as_user("whoami", name=name)


def run_as_user(script: str, timeout: float = 900, name: str = USER_ACCOUNT) -> str:
    """Lance script sous le compte standard, par une tâche planifiée ponctuelle : ouverture de session « batch »,
    jeton complet, sans droits d'administrateur. Mot de passe tiré au hasard pour l'occasion puis remplacé, jamais
    rendu ni conservé ; tâche et script (qui peut contenir le jeton du lab) supprimés même en échec. Le script est
    écrit hors du profil du compte : créer C:\\Users\\<compte> en administrateur avant sa première session
    détournerait le profil. Rend la sortie du script ; WinVMError s'il échoue."""
    job = PREAMBLE + "try {\n" + script + "\n} catch { Write-Output $_; exit 1 }\nexit 0\n"
    payload = base64.b64encode(job.encode("utf-8")).decode("ascii")
    return ps(NEW_PASSWORD_PS + f"""
$name = {_ps_quote(name)}
$dir = {_ps_quote(REMOTE_DIR + "\\jobs\\" + name)}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /grant "$env:COMPUTERNAME\\${{name}}:(OI)(CI)M" | Out-Null
$job = Join-Path $dir 'job.ps1'; $out = Join-Path $dir 'out.txt'
Remove-Item $out -Force -ErrorAction SilentlyContinue
[IO.File]::WriteAllText($job, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')), (New-Object Text.UTF8Encoding $true))
$task = 'SYNTRAF lab user job'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command & '$job' *> '$out'; exit `$LASTEXITCODE"
$pw = New-LabPassword
Set-LocalUser -Name $name -Password (ConvertTo-SecureString $pw -AsPlainText -Force)
try {{
    Register-ScheduledTask -TaskName $task -Action $action -User "$env:COMPUTERNAME\\$name" -Password $pw -RunLevel Limited -Force | Out-Null
    Remove-Variable pw
    Start-ScheduledTask -TaskName $task
    $deadline = (Get-Date).AddSeconds({int(timeout) - 30})
    Start-Sleep -Seconds 2
    while ((Get-ScheduledTask -TaskName $task).State -in 'Running', 'Queued') {{
        if ((Get-Date) -gt $deadline) {{ Stop-ScheduledTask -TaskName $task; throw "compte $name : délai dépassé" }}
        Start-Sleep -Seconds 2
    }}
    $result = (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
    if ($result -eq 267011) {{ throw "compte $name : la tâche n'a pas démarré (droit SeBatchLogonRight ? ensure_user_account)" }}
}} finally {{
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Set-LocalUser -Name $name -Password (ConvertTo-SecureString (New-LabPassword) -AsPlainText -Force)
    $text = if (Test-Path $out) {{ Get-Content $out -Raw }} else {{ '' }}
    Remove-Item -LiteralPath $job, $out -Force -ErrorAction SilentlyContinue
}}
if ($result -ne 0) {{ throw "compte $name : code $result`n$text" }}
$text
""", timeout=timeout)
