<#
Désinstallation de SYNTRAF (serveur ou sonde) sous Windows. -Purge efface aussi la configuration, les données et
les journaux (C:\ProgramData\SYNTRAF\<rôle>).
Sonde installée sans droits admin (install.ps1 -User) : .\uninstall.ps1 -User, dans un terminal ordinaire (pris de
lui-même sans admin quand %LOCALAPPDATA%\Programs\SYNTRAF\probe\USER_MODE existe) ; retire aussi le raccourci du
dossier Démarrage.
#>
param([string]$Prefix = "", [string]$DataDir = "", [switch]$Purge, [switch]$User)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$role = (Get-Content "$here\payload\ROLE" -Raw).Trim()
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$userPrefix = Join-Path $env:LOCALAPPDATA "Programs\SYNTRAF\$role"
$userMode = $User -or (-not $admin -and -not $Prefix -and (Test-Path (Join-Path $userPrefix "USER_MODE")))
if ($userMode) {
    if (-not $Prefix) { $Prefix = $userPrefix }
    if (-not $DataDir) { $DataDir = Join-Path $env:LOCALAPPDATA "SYNTRAF\$role" }
}
if (-not $Prefix) { $Prefix = Join-Path $env:ProgramFiles "SYNTRAF\$role" }
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData "SYNTRAF\$role" }
# .syntraf-preserved doit être un dossier : un fichier ou un lien (même vers un dossier) ferait échouer la mise à l'abri
# après coup. À appeler AVANT d'arrêter les services ou de toucher au moindre fichier.
function Assert-PreservedDirectory([string]$PrefixDir) {
    $keep = Join-Path $PrefixDir ".syntraf-preserved"
    try { $item = Get-Item -LiteralPath $keep -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    if (-not $item.PSIsContainer -or $item.LinkType) {
        throw "$keep existe mais n'est pas un dossier (fichier ou lien) ; il doit recevoir l'identité à garder. Le déplacer ou le supprimer à la main, puis relancer. Rien n'a été modifié."
    }
}

if (-not $Purge) { Assert-PreservedDirectory $Prefix }
# Icônes de la zone de notification (syntraf-tray.pyw, toutes les sessions) : fermées proprement (le fichier d'arrêt est
# lu chaque seconde : l'icône se retire, sans icône fantôme), arrêtées si elles traînent ; même avec -NoService (elles
# tiennent pythonw.exe du préfixe, que l'installation remplace)
# Chemin sous $Prefix : comparaison littérale (un -like prendrait les crochets d'un préfixe pour un motif)
function Test-UnderPrefix([string]$Path, [string]$Dir = $Prefix) {
    if (-not $Path) { return $false }
    try {
        # « / » ou chemin relatif : les deux côtés normalisés (relatif = dossier courant de PowerShell)
        $root = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)).TrimEnd('\') + '\'
        $full = [IO.Path]::GetFullPath($Path)
    } catch { return $false }
    return $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)
}
function Stop-TrayIcons {
    $stop = Join-Path $Prefix "syntraf-tray.stop"
    # celui d'une installation interrompue fermerait les icônes à chaque ouverture de session
    Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
    $find = { Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*syntraf-tray.pyw*" -and (Test-UnderPrefix $_.ExecutablePath) } }
    if (-not (& $find)) { return }
    try {
        # contenu propre à ce passage : l'icône n'obéit qu'à un fichier apparu ou changé pendant qu'elle tourne (un
        # fichier resté d'une installation interrompue est sans effet). Renouvelé à chaque tour : une icône qui
        # démarre au moment de la pose, et le prend pour référence, voit le suivant. L'icône relit le fichier chaque
        # seconde : 8 s d'attente, prolongées à 8 s après l'apparition de chaque nouvelle icône (démarrage lent :
        # ouverture de session, antivirus), 30 s au plus.
        $clock, $until, $known = [Diagnostics.Stopwatch]::StartNew(), 8000, @{}
        while ($clock.ElapsedMilliseconds -lt [Math]::Min($until, 30000)) {
            $icons = @(& $find)
            if (-not $icons) { break }
            foreach ($icon in $icons) {
                if (-not $known.ContainsKey($icon.ProcessId)) {
                    $known[$icon.ProcessId] = $true
                    $until = [Math]::Max($until, $clock.ElapsedMilliseconds + 8000)
                }
            }
            try { [IO.File]::WriteAllText($stop, "$PID $([guid]::NewGuid())") } catch { }
            Start-Sleep -Milliseconds 500
        }
    } finally {
        Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
    }
    # celles qui restent, ou qui ont démarré après le dernier relevé : arrêtées (elles tiennent pythonw.exe du préfixe)
    & $find | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}
# Raccourci de l'icône dans un dossier Démarrage : retiré s'il lance l'icône de CETTE installation (ou d'une
# installation disparue) ; celui d'une autre installation présente est laissé (elle a sa propre icône)
function Remove-TrayShortcut([string]$Folder) {
    $lnk = Join-Path $Folder "SYNTRAF probe tray.lnk"
    if (-not (Test-Path -LiteralPath $lnk)) { return }
    $script = ""
    try {
        $arguments = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).Arguments
        if ($arguments -match '^\s*"([^"]+)"') { $script = $Matches[1] }
    } catch { }
    if (-not $script -or (Test-UnderPrefix $script) -or -not (Test-Path -LiteralPath $script)) {
        Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue
    }
}
# Dossier Démarrage de l'utilisateur. Windows le rend vide pour un profil jamais ouvert dans Explorer (installation par
# un outil de gestion, session « batch ») : son emplacement par défaut est alors pris et créé, celui que Windows lira à
# la prochaine ouverture de session (VM Windows du lab, 2026-12-15 : Join-Path plantait sur la chaîne vide).
function Get-UserStartup([string]$Known = [Environment]::GetFolderPath("Startup")) {
    if ($Known) { return $Known }
    $folder = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
    return $folder
}
# Processus de CETTE installation (python, pythonw, iperf3 livré…) : arrêtés et attendus jusqu'à leur fin réelle.
# Stop-Process rend la main avant que Windows ait fermé le processus : remplacer python\ aussitôt échouait sur une DLL
# encore tenue (python\DLLs\libcrypto-3-x64.dll, 1 fois sur 3, VM Windows du lab, 2026-12-15).
# WMI en panne : liste par Get-Process (chemin de chaque processus), jamais une liste vide prise pour « plus rien ».
function Stop-PrefixProcesses([int]$TimeoutMs = 30000, [string]$Hint = "Les arrêter, puis relancer. Rien n'a été remplacé.") {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $warned = $false
    while ($true) {
        try {
            $all = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; ProcessId = $_.ProcessId; ExecutablePath = $_.ExecutablePath } })
        } catch {
            if (-not $warned) { Write-Warning "WMI indisponible ($_) : processus listés par Get-Process"; $warned = $true }
            $all = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.ProcessName; ProcessId = $_.Id; ExecutablePath = $_.Path } })
        }
        $left = @($all | Where-Object { Test-UnderPrefix $_.ExecutablePath })
        if (-not $left) { return }
        if ($clock.ElapsedMilliseconds -ge $TimeoutMs) {
            throw "Processus encore en marche sous $Prefix après $($TimeoutMs / 1000) s : $(($left | ForEach-Object { "$($_.Name) ($($_.ProcessId))" }) -join ', '). $Hint"
        }
        foreach ($proc in $left) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            try { (Get-Process -Id $proc.ProcessId -ErrorAction Stop).WaitForExit(2000) | Out-Null } catch { }
        }
    }
}

# Lanceur (tâche planifiée) ou raccourci qui appartient à CE préfixe, ou à une installation disparue : seul celui-là est
# retiré. Une installation plus récente dans un autre dossier a repris le même nom de tâche et de raccourci (B416) :
# `uninstall.ps1 -Prefix <ancien dossier>` ne doit pas la défaire.
function Test-OwnedLauncher([string]$Path) {
    $path = "$Path".Trim().Trim('"')
    if (-not $path) { return $true }
    return (Test-UnderPrefix $path) -or -not (Test-Path -LiteralPath $path)
}
Stop-TrayIcons
# icône de la zone de notification : raccourci de l'utilisateur (mode utilisateur) ou de tous les utilisateurs
foreach ($folder in (Get-UserStartup), [Environment]::GetFolderPath("CommonStartup")) {
    Remove-TrayShortcut $folder
}
if (-not $userMode) {
    foreach ($task in "SYNTRAF $role", "SYNTRAF grafana", "SYNTRAF victoriametrics") {
        if ($role -ne "server" -and $task -ne "SYNTRAF $role") { continue }
        $existing = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        if ($existing) {
            $execute = @($existing.Actions | ForEach-Object { $_.Execute }) | Select-Object -First 1
            if (-not (Test-OwnedLauncher $execute)) {
                Write-Host "La tâche « $task » lance une autre installation ($execute) : laissée en place."
                continue
            }
            Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        }
    }
} else {
    # mode utilisateur : le raccourci du dossier Démarrage d'abord (plus de relance à l'ouverture de session)
    $lnk = Join-Path (Get-UserStartup) "SYNTRAF probe.lnk"
    if (Test-Path -LiteralPath $lnk) {
        $target = ""
        try {
            $arguments = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).Arguments
            if ($arguments -match '^\s*"([^"]+)"') { $target = $Matches[1] }
        } catch { }
        if (Test-OwnedLauncher $target) { Remove-Item -LiteralPath $lnk -Force }
        else { Write-Host "Le raccourci « $lnk » lance une autre installation ($target) : laissé en place." }
    }
}
Stop-PrefixProcesses -Hint "Les arrêter, puis relancer uninstall.ps1 (le service est déjà retiré)."
# S016 : sous le superviseur, SYNTRAF range ses données persistantes dans <préfixe>\app (crypto\ : clés X509 épinglées,
# clés RSA iperf3, certificats web ; paths.json ; reachability.json ; host_selftests.json). Sans -Purge elles sont mises à l'abri par
# déplacement (même volume : renommage, droits et ACL conservés, aucune copie) dans <préfixe>\.syntraf-preserved, le
# reste de <préfixe> est supprimé, et la prochaine installation les remet dans <préfixe>\app. Règle de conflit (la même
# que install.ps1) : un élément présent dans app est celui EN SERVICE et gagne ; si .syntraf-preserved contient déjà le
# même élément, celui-ci y est écarté en <élément>.old-<horodatage> (jamais effacé, avertissement). Une erreur arrête le
# script avant toute suppression. Exception : si .syntraf-preserved\.install-in-progress d'une installation interrompue
# est là, l'élément conservé gagne aussi (celui d'app est écarté en .old-*). -Purge supprime <préfixe> entièrement.
function Get-AppDataItems { "crypto", "paths.json", "reachability.json", "host_selftests.json" }

function Save-AppData([string]$PrefixDir) {
    $app = Join-Path $PrefixDir "app"; $keep = Join-Path $PrefixDir ".syntraf-preserved"
    foreach ($item in Get-AppDataItems) {
        $src = Join-Path $app $item
        if (-not (Test-Path -LiteralPath $src)) { continue }
        New-Item -ItemType Directory -Force $keep | Out-Null
        $dst = Join-Path $keep $item
        if (Test-Path -LiteralPath $dst) {
            $stamp = Get-Date -Format yyyyMMdd-HHmmss; $n = 1
            $old = "$dst.old-$stamp"
            while (Test-Path -LiteralPath $old) { $n++; $old = "$dst.old-$stamp-$n" }
            if (Test-Path -LiteralPath (Join-Path $keep ".install-in-progress")) {
                # installation précédente interrompue : l'élément d'app est né du redémarrage du service sans identité,
                # l'élément conservé est celui que les sondes connaissent : il gagne, celui d'app est écarté à sa place
                Move-Item -LiteralPath $src -Destination $old
                Write-Warning "Installation précédente interrompue ; $item conservé dans $keep est gardé, celui de $app est écarté sous $old"
                continue
            }
            Move-Item -LiteralPath $dst -Destination $old
            Write-Warning "$item de $app est celui en service ; celui qui était conservé dans $keep est écarté sous $old"
        }
        Move-Item -LiteralPath $src -Destination $dst
    }
}

# Le conflit est résolu : le marqueur d'une installation interrompue n'a plus lieu d'être
function Clear-InstallInProgress([string]$PrefixDir) {
    $marker = Join-Path (Join-Path $PrefixDir ".syntraf-preserved") ".install-in-progress"
    if (Test-Path -LiteralPath $marker) { Remove-Item -LiteralPath $marker }
}

# Les <élément>.old-* écartés par la règle de conflit ne sont jamais effacés (clés privées possibles) : les signaler
function Show-OldCopies([string]$PrefixDir) {
    $keep = Join-Path $PrefixDir ".syntraf-preserved"
    if (-not (Test-Path -LiteralPath $keep -PathType Container)) { return }
    $old = @(Get-ChildItem -LiteralPath $keep -Force | Where-Object { $_.Name -like "*.old-*" } | ForEach-Object { $_.FullName })
    if ($old.Count) { Write-Host ("Anciennes copies écartées : " + ($old -join ", ") + ", à supprimer à la main si inutiles (elles peuvent contenir des clés privées).") }
}

# Supprime tout <préfixe> sauf .syntraf-preserved
function Remove-PrefixKeepingPreserved([string]$PrefixDir) {
    if (-not (Test-Path -LiteralPath $PrefixDir)) { return }
    Get-ChildItem -LiteralPath $PrefixDir -Force | Where-Object { $_.Name -ne ".syntraf-preserved" } |
        ForEach-Object { Remove-Item -Recurse -Force -LiteralPath $_.FullName }
    if (@(Get-ChildItem -LiteralPath $PrefixDir -Force).Count -eq 0) { Remove-Item -LiteralPath $PrefixDir }
}

# Dossier parent « SYNTRAF » (Program Files, ProgramData, %LOCALAPPDATA%\Programs, %LOCALAPPDATA%) : retiré s'il est
# vide (aucun autre rôle ni autre sonde) ; jamais un autre dossier
function Remove-EmptySyntrafParent([string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and (Split-Path -Leaf $parent) -eq "SYNTRAF" -and (Test-Path -LiteralPath $parent -PathType Container) -and
        @(Get-ChildItem -LiteralPath $parent -Force).Count -eq 0) { Remove-Item -LiteralPath $parent }
}

if ($Purge) {
    # journal d'erreurs de l'icône (utilisateur qui désinstalle)
    Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA "SYNTRAF") -Filter "syntraf-tray.log*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    if (Test-Path $Prefix) { Remove-Item -Recurse -Force $Prefix }
    if (Test-Path $DataDir) { Remove-Item -Recurse -Force $DataDir }
    Remove-EmptySyntrafParent $Prefix
    Remove-EmptySyntrafParent $DataDir
    Write-Host "SYNTRAF $role désinstallé (configuration, données et journaux effacés)."
} else {
    Save-AppData $Prefix
    Clear-InstallInProgress $Prefix
    Remove-PrefixKeepingPreserved $Prefix
    if (Test-Path -LiteralPath (Join-Path $Prefix ".syntraf-preserved")) {
        Write-Host "SYNTRAF $role désinstallé. Gardé : $DataDir ; identité et état gardés dans $Prefix\.syntraf-preserved, remis en place par la prochaine installation ; -Purge pour tout effacer."
        Show-OldCopies $Prefix
    } else {
        Write-Host "SYNTRAF $role désinstallé. Gardé : $DataDir (-Purge pour l'effacer)."
    }
}
