<#
Installation hors ligne de SYNTRAF (serveur ou sonde) sous Windows. PowerShell en administrateur :

    .\install.ps1 -Server 10.0.0.5 -Token <jeton>      # sonde
    .\install.ps1                                      # serveur + VictoriaMetrics + Grafana, reliés

Réinstaller par-dessus une installation existante la met à jour : la configuration et les données sont gardées.
Chaque service est une tâche planifiée (« SYNTRAF <rôle> », et pour le serveur « SYNTRAF victoriametrics » et
« SYNTRAF grafana ») lancée au démarrage sous le compte SYSTEM et relancée si elle s'arrête.

Sonde sans droits admin (poste de travail) : .\install.ps1 -User -Server 10.0.0.5 -Token <jeton>, dans un terminal
ordinaire (sans admin et sans -NoService, le mode utilisateur est pris de lui-même). Code et données sous
%LOCALAPPDATA%, démarrage à l'ouverture de session par un raccourci du dossier Démarrage (pythonw.exe, sans fenêtre),
et la sonde annonce au serveur qu'elle ne reçoit aucune connexion (NO_INBOUND) : elle ouvre elle-même les deux sens.
#>
param(
    [string]$Server = "", [string]$Token = "", [string]$Uid = "",
    [int]$ServerPort = 6531, [int]$WebuiPort = 5000, [int]$GrafanaPort = 3000, [int]$RetentionMonths = 12,
    [string]$Prefix = "", [string]$DataDir = "", [switch]$NoService, [switch]$NoStack, [switch]$User
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$role = (Get-Content "$here\payload\ROLE" -Raw).Trim()
$version = (Get-Content "$here\payload\VERSION" -Raw).Trim()
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
# -User en administrateur : la sonde démarrerait avec un jeton élevé (ses fichiers secrets illisibles ensuite sans
# élévation) et, élevée avec un autre compte, s'installerait dans le profil de ce compte
if ($User -and $admin) { throw "-User s'utilise dans un terminal ordinaire (sans administrateur), ouvert par l'utilisateur du poste. En administrateur, installer sans -User (service)." }
# Mode utilisateur (sonde sans droits admin, poste de travail) : -User, ou lancé sans admin et sans -NoService
$userMode = $User -or (-not $admin -and -not $NoService)
if ($userMode) {
    if ($role -ne "probe") { throw "Le serveur s'installe en administrateur." }
    if ((Test-Path (Join-Path $env:ProgramData "SYNTRAF\probe\config.toml")) -or
        (Get-ScheduledTask -TaskName "SYNTRAF probe" -ErrorAction SilentlyContinue)) {
        throw "Une sonde SYNTRAF est déjà installée en administrateur sur ce poste : la désinstaller d'abord, ou relancer l'installation en administrateur (sans -User) pour la mettre à jour."
    }
    if (-not $Prefix) { $Prefix = Join-Path $env:LOCALAPPDATA "Programs\SYNTRAF\$role" }
    if (-not $DataDir) { $DataDir = Join-Path $env:LOCALAPPDATA "SYNTRAF\$role" }
}
if (-not $Prefix) { $Prefix = Join-Path $env:ProgramFiles "SYNTRAF\$role" }
if (-not $DataDir) { $DataDir = Join-Path $env:ProgramData "SYNTRAF\$role" }
$conf = Join-Path $DataDir "config.toml"
$logDir = Join-Path $DataDir "log"
$dataSub = Join-Path $DataDir "data"
$task = "SYNTRAF $role"
$stack = ($role -eq "server") -and (Test-Path "$here\payload\stack\victoria-metrics.zip") -and -not $NoStack
$tasks = @($task)
if ($stack) { $tasks = @("SYNTRAF victoriametrics", "SYNTRAF grafana", $task) }

if ($Token -and ($Token.Length -lt 5 -or $Token.Length -gt 255)) { throw "Le jeton doit faire de 5 à 255 caractères." }
if ($role -eq "probe" -and -not (Test-Path $conf) -and (-not $Server -or -not $Token)) {
    throw "Première installation d'une sonde : -Server et -Token sont nécessaires."
}

# Les .cmd (lanceur de la tâche, VictoriaMetrics, Grafana) sont lus par cmd.exe dans la page de code OEM de la console
# (sous SYSTEM, celle du système : OEMCP), pas en ASCII ni en UTF-8 : un préfixe accentué (C:\Users\Éric, très courant)
# doit y être écrit en OEM, sinon « é » devenait « ? » et python ne démarrait jamais alors que l'installation se disait
# réussie (W1b). Un caractère absent de cette page est refusé avant toute modification (-Lenient : mode utilisateur,
# où le lanceur n'est pas utilisé et ne doit pas faire échouer l'installation). -CodePage : page imposée (essais).
# Windows réglé en UTF-8 (« bêta », OEMCP = 65001) : cmd.exe lit un .cmd en UTF-8, tout caractère est donc écrivable ;
# fichier SANS BOM (GetEncoding(65001) en écrit un, et « @echo off » devient illisible).
function Get-CmdEncoding([switch]$Lenient, [int]$CodePage = 0) {
    $cp = $CodePage
    if (-not $cp) {
        try { $cp = [int](Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage" -Name OEMCP -ErrorAction Stop).OEMCP }
        catch { $cp = [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage }
    }
    if ($cp -eq 65001) { return New-Object Text.UTF8Encoding($false, -not $Lenient) }
    if ($Lenient) { return [Text.Encoding]::GetEncoding($cp) }
    [Text.Encoding]::GetEncoding($cp, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
}
function Test-CmdReadable([string]$Text, $Encoding) {
    if ($Text -cmatch '^[\x20-\x7E]*$') { return $true }
    # encodage strict (ExceptionFallback), pages à un ou plusieurs octets (932, 936, 949, 950) comme UTF-8
    try { $null = $Encoding.GetBytes($Text); return $true } catch { return $false }
}
function Write-CmdFile([string]$Path, [string]$Text, $Encoding) { [IO.File]::WriteAllText($Path, (($Text -replace "`r?`n", "`r`n") + "`r`n"), $Encoding) }
$cmdEncoding = Get-CmdEncoding -Lenient:$userMode
if (-not $userMode) {
    foreach ($dir in $Prefix, $DataDir) {
        if (-not (Test-CmdReadable $dir $cmdEncoding)) {
            throw "Le dossier « $dir » contient des caractères que cmd.exe ne peut pas lire (page de code OEM $($cmdEncoding.CodePage)) : les lanceurs de la tâche planifiée ne démarreraient jamais. Rien n'a été modifié. Relancer avec -Prefix (et -DataDir) vers un dossier sans ces caractères, par exemple C:\SYNTRAF\$role."
        }
    }
}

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
# -Dir : autre dossier d'installation que $Prefix (installation précédente ailleurs). Le cmd.exe du lanceur (son
# exécutable est dans System32) est reconnu à sa ligne de commande et arrêté d'abord : il relancerait le superviseur.
# Le « parent » d'un processus créé APRÈS lui est un numéro réutilisé. Les heures de création sont locales : à l'heure
# répétée d'un changement d'heure (novembre), 01:30 (heure d'été) et 01:20 (heure normale) se lisent à l'envers, et
# ToUniversalTime lirait aussi une heure ambiguë comme normale. Quand les DEUX sont dans l'heure répétée, leur ordre est
# inconnaissable : pas de preuve. Une seule ambiguë : l'autre est avant ou après toute cette heure, l'ordre est certain.
function Test-ReusedParent($Parent, $Child, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local) {
    if (-not $Parent -or -not $Child) { return $false }
    $gap = ([datetime]$Parent) - ([datetime]$Child)
    if ($gap -le [timespan]::Zero) { return $false }
    if ($Zone.IsAmbiguousTime([datetime]$Parent) -and $Zone.IsAmbiguousTime([datetime]$Child)) { return $false }
    $true
}
function Stop-PrefixProcesses([int]$TimeoutMs = 30000, [string]$Hint = "Les arrêter, puis relancer. Rien n'a été remplacé.", [string]$Dir = $Prefix) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $warned = $false
    $launcherDir = $Dir.TrimEnd('\', '/').Replace('/', '\') + '\'
    while ($true) {
        try {
            $all = @(Get-CimInstance Win32_Process -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; ProcessId = $_.ProcessId; ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; ParentProcessId = $_.ParentProcessId; CreationDate = $_.CreationDate } })
        } catch {
            if (-not $warned) { Write-Warning "WMI indisponible ($_) : processus listés par Get-Process"; $warned = $true }
            $all = @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.ProcessName; ProcessId = $_.Id; ExecutablePath = $_.Path; CommandLine = ""; ParentProcessId = 0; CreationDate = $(try { $_.StartTime } catch { $null }) } })
        }
        # Jamais un ancêtre de ce processus (le cmd.exe d'un outil de déploiement qui attend l'installateur, ou d'un
        # lanceur qui l'a démarré) : l'arrêter ferait perdre le code de sortie à l'appelant
        # Un PID réutilisé ne fait pas un ancêtre : le parent d'un processus a été créé avant lui (ParentProcessId reste
        # celui d'un parent mort dont le numéro a été donné à un autre processus, un python de la sonde par exemple)
        $ancestors = @{}
        $walk = $PID
        $childStart = $null
        while ($walk -and -not $ancestors.ContainsKey([int]$walk)) {
            $me = $all | Where-Object { $_.ProcessId -eq $walk } | Select-Object -First 1
            if ($me -and (Test-ReusedParent $me.CreationDate $childStart)) { break }
            $ancestors[[int]$walk] = $true
            $childStart = if ($me) { $me.CreationDate } else { $null }
            $walk = if ($me) { $me.ParentProcessId } else { 0 }
        }
        # cmd.exe de lanceur : sa ligne de commande exécute <dossier>\syntraf-service.cmd, run-victoriametrics.cmd ou
        # run-grafana.cmd (pas un cmd.exe qui contient seulement le préfixe et « .cmd », comme install.cmd)
        $launcherCmds = @("syntraf-service.cmd", "run-victoriametrics.cmd", "run-grafana.cmd" | ForEach-Object { $launcherDir + $_ })
        $isLauncher = { param([string]$Line) foreach ($l in $launcherCmds) { if ($Line.IndexOf($l, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }; $false }
        $left = @($all | Where-Object { -not $ancestors.ContainsKey([int]$_.ProcessId) -and ((Test-UnderPrefix $_.ExecutablePath $Dir) -or
            ($_.Name -eq "cmd.exe" -and $_.CommandLine -and (& $isLauncher $_.CommandLine))) })
        if (-not $left) { return }
        if ($clock.ElapsedMilliseconds -ge $TimeoutMs) {
            throw "Processus encore en marche sous $Dir après $($TimeoutMs / 1000) s : $(($left | ForEach-Object { "$($_.Name) ($($_.ProcessId))" }) -join ', '). $Hint"
        }
        foreach ($proc in ($left | Sort-Object { $_.Name -ne "cmd.exe" })) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            try { (Get-Process -Id $proc.ProcessId -ErrorAction Stop).WaitForExit(2000) | Out-Null } catch { }
        }
    }
}

# Installation précédente dans un AUTRE dossier (B416) : la tâche « SYNTRAF <rôle> » existante (son action lance
# <dossier>\syntraf-service.cmd) ou le raccourci du mode utilisateur (<dossier>\syntraf-user.pyw). Sans cela, ses
# processus (superviseur, enfant, iperf3, lanceur) continuaient à côté de la nouvelle, avec la même identité de sonde.
function Get-LauncherPrefix([string]$Execute) {
    $path = "$Execute".Trim().Trim('"')
    if ((Split-Path -Leaf $path) -notin "syntraf-service.cmd", "run-victoriametrics.cmd", "run-grafana.cmd") { return "" }
    Split-Path -Parent $path
}
function Get-ShortcutPrefix([string]$Arguments) {
    if ($Arguments -match '^\s*"([^"]+)"' -and (Split-Path -Leaf $Matches[1]) -eq "syntraf-user.pyw") { return (Split-Path -Parent $Matches[1]) }
    ""
}
# Dossiers candidats : sans doublon, sans $Prefix lui-même, qui existent
function Select-OtherPrefixes([string[]]$Candidates) {
    $mine = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Prefix)).TrimEnd('\')
    $seen = @{}
    foreach ($dir in $Candidates) {
        if (-not $dir) { continue }
        try { $full = [IO.Path]::GetFullPath($dir).TrimEnd('\') } catch { continue }
        if ($full -ieq $mine -or $seen.ContainsKey($full.ToLowerInvariant()) -or -not (Test-Path -LiteralPath $full -PathType Container)) { continue }
        $seen[$full.ToLowerInvariant()] = $true
        $full
    }
}
# Dossier de la sonde en mode utilisateur de ce compte (raccourci « SYNTRAF probe.lnk » du dossier Démarrage), "" sinon
function Get-UserShortcutPrefix([string]$Startup = [Environment]::GetFolderPath("Startup")) {
    if ($role -eq "probe" -and $Startup) {
        $lnk = Join-Path $Startup "SYNTRAF probe.lnk"
        if (Test-Path -LiteralPath $lnk) {
            try { return (Get-ShortcutPrefix (New-Object -ComObject WScript.Shell).CreateShortcut($lnk).Arguments) } catch { }
        }
    }
    ""
}
function Get-OtherPrefixes {
    $found = @()
    foreach ($t in $tasks) {
        $existing = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        if ($existing) { foreach ($action in @($existing.Actions)) { $found += Get-LauncherPrefix $action.Execute } }
    }
    $found += Get-UserShortcutPrefix
    @(Select-OtherPrefixes $found)
}
# Le raccourci du mode utilisateur lance-t-il la sonde de CE dossier ? Select-OtherPrefixes écarte $Prefix : une installation
# en service dans le dossier d'une sonde en mode utilisateur laissait son raccourci, et la sonde revenait à l'ouverture de session
function Test-UserShortcutIsHere([string]$Startup = [Environment]::GetFolderPath("Startup")) {
    $dir = Get-UserShortcutPrefix $Startup
    if (-not $dir) { return $false }
    try {
        $mine = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Prefix)).TrimEnd('\')
        return ([IO.Path]::GetFullPath($dir).TrimEnd('\') -ieq $mine)
    } catch { return $false }
}
# Une installation en SERVICE remplace la sonde en mode utilisateur du même compte (install.ps1 refuse déjà -User quand une
# sonde admin existe : une seule sonde par poste, sinon deux sondes du même poste se mesurent entre elles) : ses processus
# sont arrêtés ET son raccourci de démarrage est retiré, sinon elle reviendrait à la prochaine ouverture de session.
# Retire le raccourci s'il lance un des dossiers $UserPrefixes ; rend vrai s'il l'a retiré.
function Remove-ReplacedUserShortcut([string[]]$UserPrefixes, [string]$Startup = [Environment]::GetFolderPath("Startup")) {
    if (-not $UserPrefixes -or -not $Startup) { return $false }
    $lnk = Join-Path $Startup "SYNTRAF probe.lnk"
    if (-not (Test-Path -LiteralPath $lnk)) { return $false }
    Remove-Item -LiteralPath $lnk -Force
    $true
}
# La ligne qui annonce une ancienne installation laissée à sa place : dit vrai sur ce qui la fait redémarrer
function Get-PreviousInstallLine([string]$Previous, [bool]$UserPrevious, [bool]$ShortcutRemoved) {
    $how = if ($ShortcutRemoved) { "arrêtée, son raccourci de démarrage est retiré : elle ne démarre plus" } else { "arrêtée, elle ne démarre plus" }
    "L'ancienne installation reste dans $Previous ($how). Pour la retirer, sans effacer la configuration : .\uninstall.ps1$(if ($UserPrevious) { ' -User' }) -Prefix '$Previous'"
}
# Arrête ce qui tourne avant tout remplacement : les tâches existantes, les processus des installations précédentes puis
# ceux de CE dossier. Un échec avant tout remplacement ne laisse pas la sonde arrêtée : les tâches qui tournaient sont
# relancées (leur lanceur est celui de l'installation existante, intacte), et l'avertissement le dit.
function Stop-BeforeReplacement([string[]]$TaskNames, [string[]]$PreviousDirs, [bool]$StopTasks) {
    $wasRunning = @()
    try {
        if ($StopTasks) {
            foreach ($t in $TaskNames) {
                $existing = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
                if ($existing) {
                    if ("$($existing.State)" -eq "Running") { $wasRunning += $t }
                    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
                }
            }
        }
        foreach ($previous in $PreviousDirs) {
            Write-Host "Installation précédente dans $previous : arrêt de ses processus (elle ferait doublon avec la nouvelle)."
            Stop-PrefixProcesses -Dir $previous -Hint "Les arrêter (ou désinstaller l'ancienne installation : uninstall.ps1 -Prefix '$previous'), puis relancer. Rien n'a été remplacé."
        }
        Stop-PrefixProcesses
    } catch {
        $failure = $_
        $restarted = @()
        foreach ($t in $wasRunning) {
            try { Start-ScheduledTask -TaskName $t -ErrorAction Stop; $restarted += $t }
            catch { Write-Warning "La tâche « $t » n'a pas pu être relancée : $_" }
        }
        if ($restarted) { Write-Warning "Installation interrompue avant tout remplacement : l'installation existante tournait, ses tâches sont relancées ($($restarted -join ', '))." }
        throw $failure
    }
}

Write-Host "SYNTRAF $role $version -> $Prefix"
Assert-PreservedDirectory $Prefix
Stop-TrayIcons
$previousPrefixes = @()
$userPrefixes = @()
$userShortcutHere = $false
if (-not $NoService) {
    $userShortcutHere = Test-UserShortcutIsHere
    $previousPrefixes = @(Get-OtherPrefixes)
    # parmi elles, la sonde en mode utilisateur de ce compte (son raccourci), à retirer si on installe le service
    $userPrefixes = @(Select-OtherPrefixes @(Get-UserShortcutPrefix) | Where-Object { $previousPrefixes -contains $_ })
    Stop-BeforeReplacement -TaskNames $tasks -PreviousDirs $previousPrefixes -StopTasks (-not $userMode)
}
New-Item -ItemType Directory -Force $Prefix, $DataDir, $logDir, $dataSub | Out-Null

# S016 : sous le superviseur, SYNTRAF range ses données persistantes dans <préfixe>\app (crypto\ : clés X509 épinglées,
# clés RSA iperf3, certificats web ; paths.json ; reachability.json ; host_selftests.json), que cette installation efface. Elles sont donc
# mises à l'abri avant l'effacement (déplacement dans <préfixe>\.syntraf-preserved, même volume : renommage, droits
# conservés, aucune copie) et remises dans le nouveau <préfixe>\app ensuite ; uninstall.ps1 (sans -Purge) laisse le même
# dossier. Règle de conflit unique (la même dans uninstall.ps1) : un élément présent dans app est celui EN SERVICE et
# gagne ; si .syntraf-preserved contient déjà le même élément, celui-ci y est écarté en <élément>.old-<horodatage>
# (jamais effacé, avertissement). Exception : si .syntraf-preserved\.install-in-progress est là (installation précédente
# interrompue entre la mise à l'abri et la remise en place, le service a pu recréer une identité dans app), l'élément
# CONSERVÉ gagne et celui d'app est écarté en .old-*. Une erreur arrête le script.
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

# Marque la mise à l'abri faite PAR L'INSTALLATION (après le déplacement des éléments) ; Restore-AppData l'efface une fois
# tout remis en place. Encore là à l'installation suivante, il signale une installation interrompue. uninstall.ps1 ne
# l'écrit jamais.
function Set-InstallInProgress([string]$PrefixDir) {
    $keep = Join-Path $PrefixDir ".syntraf-preserved"
    if (Test-Path -LiteralPath $keep -PathType Container) { New-Item -ItemType File -Force (Join-Path $keep ".install-in-progress") | Out-Null }
}

# Remet dans le nouveau <préfixe>\app ce que Save-AppData (ou uninstall.ps1) a mis à l'abri. Un élément déjà présent dans
# app (livré par le package) n'est jamais écrasé : l'élément conservé reste en place (avertissement). Le dossier est
# supprimé s'il est vide, gardé dès qu'il reste quoi que ce soit (élément resté, ou <élément>.old-*).
function Restore-AppData([string]$PrefixDir) {
    $app = Join-Path $PrefixDir "app"; $keep = Join-Path $PrefixDir ".syntraf-preserved"
    if (-not (Test-Path -LiteralPath $keep)) { return }
    foreach ($item in Get-AppDataItems) {
        $src = Join-Path $keep $item
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $dst = Join-Path $app $item
        if (Test-Path -LiteralPath $dst) {
            Write-Warning "$dst existe déjà ; l'élément conservé reste dans $keep"
        } else {
            Move-Item -LiteralPath $src -Destination $dst
        }
    }
    $marker = Join-Path $keep ".install-in-progress"
    if (Test-Path -LiteralPath $marker) { Remove-Item -LiteralPath $marker }
    if (@(Get-ChildItem -LiteralPath $keep -Force).Count -eq 0) { Remove-Item -LiteralPath $keep }
    else { Write-Warning "$keep n'est pas vide, il est gardé" }
}

# Les <élément>.old-* écartés par la règle de conflit ne sont jamais effacés (clés privées possibles) : les signaler
function Show-OldCopies([string]$PrefixDir) {
    $keep = Join-Path $PrefixDir ".syntraf-preserved"
    if (-not (Test-Path -LiteralPath $keep -PathType Container)) { return }
    $old = @(Get-ChildItem -LiteralPath $keep -Force | Where-Object { $_.Name -like "*.old-*" } | ForEach-Object { $_.FullName })
    if ($old.Count) { Write-Host ("Anciennes copies écartées : " + ($old -join ", ") + ", à supprimer à la main si inutiles (elles peuvent contenir des clés privées).") }
}

# Python portable, puis les dépendances depuis les wheels du package (aucun accès réseau)
if (Test-Path "$Prefix\python") { Remove-Item -Recurse -Force "$Prefix\python" }
tar -xzf "$here\payload\python.tar.gz" -C "$Prefix"
if ($LASTEXITCODE) { throw "Extraction de Python impossible" }
$py = Join-Path $Prefix "python\python.exe"

# Mode utilisateur : la politique du poste (AppLocker, antivirus) peut interdire d'exécuter des programmes depuis le
# profil ; le dire clairement plutôt qu'une sonde qui ne démarre jamais
function Assert-Runnable([string]$exe, [string[]]$arguments) {
    if (-not $userMode) { return }
    $saved = $ErrorActionPreference; $ErrorActionPreference = "Continue"  # PowerShell 5.1 : stderr redirigé ≠ erreur
    try { & $exe @arguments *> $null; $ok = ($LASTEXITCODE -eq 0) } catch { $ok = $false }
    finally { $ErrorActionPreference = $saved }
    if (-not $ok) { throw "La politique de ce poste empêche d'exécuter $exe depuis votre profil (AppLocker, antivirus) : voir avec votre service informatique." }
}
Assert-Runnable $py @("-c", "import ssl")
& $py -m pip install --no-index --find-links "$here\payload\wheels" --disable-pip-version-check --quiet --no-warn-script-location -r "$here\payload\requirements.txt"
if ($LASTEXITCODE) { throw "Installation des dépendances impossible" }

# Code et iperf3v : les données que le superviseur range dans <préfixe>\app (identité comprise) traversent le remplacement
Save-AppData $Prefix
Set-InstallInProgress $Prefix
if (Test-Path "$Prefix\app") { Remove-Item -Recurse -Force "$Prefix\app" }
Copy-Item -Recurse "$here\payload\app" "$Prefix\app"
Restore-AppData $Prefix
Show-OldCopies $Prefix
New-Item -ItemType Directory -Force "$Prefix\bin" | Out-Null
Copy-Item "$here\payload\bin\*" "$Prefix\bin\" -Force
$iperf = Join-Path $Prefix "bin\iperf3v.exe"
Assert-Runnable $iperf @("--version")

function Write-Utf8($path, $text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false)) }
function New-Secret($n) {
    $b = New-Object byte[] $n
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    [Convert]::ToBase64String($b).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}

# VictoriaMetrics (écoute en local seulement) et Grafana, provisionné : source de données et tableaux de bord SYNTRAF
if ($stack) {
    foreach ($d in "victoriametrics", "grafana", "grafana-dashboards") {
        if (Test-Path "$Prefix\$d") { Remove-Item -Recurse -Force "$Prefix\$d" }
    }
    $vmDir = Join-Path $Prefix "victoriametrics"; $gfDir = Join-Path $Prefix "grafana"
    $gfData = Join-Path $dataSub "grafana"; $vmData = Join-Path $dataSub "victoriametrics"
    $prov = Join-Path $DataDir "grafana-provisioning"
    New-Item -ItemType Directory -Force $vmDir, $gfDir, $gfData, $vmData, "$logDir\grafana", `
        "$prov\datasources", "$prov\dashboards", "$prov\plugins", "$prov\alerting" | Out-Null
    tar -xf "$here\payload\stack\victoria-metrics.zip" -C $vmDir
    if ($LASTEXITCODE) { throw "Extraction de VictoriaMetrics impossible" }
    tar -xf "$here\payload\stack\grafana.zip" -C $gfDir --strip-components=1
    if ($LASTEXITCODE) { throw "Extraction de Grafana impossible" }
    Copy-Item -Recurse "$here\payload\grafana-dashboards" "$Prefix\grafana-dashboards"
    $fwd = { param($x) $x.Replace("\", "/") }
    Write-Utf8 (Join-Path $DataDir "victoriametrics-scrape.yml") @"
# Santé de SYNTRAF : /metrics du serveur toutes les 15 s (tableau « Santé de SYNTRAF »)
scrape_configs:
  - job_name: syntraf
    scrape_interval: 15s
    scheme: https
    tls_config:
      insecure_skip_verify: true
    static_configs:
      - targets: ["127.0.0.1:$WebuiPort"]
"@
    Write-Utf8 "$prov\datasources\syntraf.yml" @"
apiVersion: 1
datasources:
  - name: VictoriaMetrics
    uid: syntraf-vm
    type: prometheus
    access: proxy
    url: http://127.0.0.1:8428
    isDefault: true
    editable: false
    jsonData: {timeInterval: 1s, httpMethod: POST}
"@
    Write-Utf8 "$prov\dashboards\syntraf.yml" @"
apiVersion: 1
providers:
  - name: syntraf
    folder: SYNTRAF
    type: file
    disableDeletion: true
    allowUiUpdates: false
    options: {path: "$(& $fwd "$Prefix\grafana-dashboards")"}
"@
    $gfIni = Join-Path $DataDir "grafana.ini"
    $gfPassFile = Join-Path $DataDir "grafana-admin-password"
    if (-not (Test-Path $gfIni)) {  # mise à jour : la vôtre est gardée
        $gfPass = New-Secret 18
        Write-Utf8 $gfPassFile "$gfPass`n"
        Write-Utf8 $gfIni @"
# Grafana de SYNTRAF, sans accès à Internet. Mot de passe admin initial : $gfPassFile
[server]
http_port = $GrafanaPort
[paths]
data = $(& $fwd $gfData)
logs = $(& $fwd "$logDir\grafana")
plugins = $(& $fwd "$gfData\plugins")
provisioning = $(& $fwd $prov)
[security]
admin_user = admin
admin_password = $gfPass
[users]
allow_sign_up = false
[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
[news]
news_feed_enabled = false
[plugins]
preinstall_disabled = true
[dashboards]
default_home_dashboard_path = $(& $fwd "$Prefix\grafana-dashboards\syntraf.json")
"@
        foreach ($f in $gfIni, $gfPassFile) { icacls $f /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null }
    }
    $vmExe = Get-ChildItem $vmDir -Filter "victoria-metrics*.exe" | Select-Object -First 1
    $vmText = @"
@echo off
"$($vmExe.FullName)" -storageDataPath="$vmData" -retentionPeriod=$RetentionMonths -httpListenAddr=127.0.0.1:8428 -promscrape.config="$DataDir\victoriametrics-scrape.yml"
"@
    Write-CmdFile (Join-Path $Prefix "run-victoriametrics.cmd") $vmText $cmdEncoding
    $gfText = @"
@echo off
cd /d "$gfDir"
"$gfDir\bin\grafana.exe" server --homepath "$gfDir" --config "$gfIni"
"@
    Write-CmdFile (Join-Path $Prefix "run-grafana.cmd") $gfText $cmdEncoding
}

# Configuration : écrite seulement à la première installation
# Sonde déjà installée et -Server ou -Token donnés : réinscription (serveur réinstallé ou remplacé). L'adresse et le
# jeton sont remplacés ; la clé du serveur mémorisée et le jeton propre donné par l'ancien serveur sont oubliés.
if ($role -eq "probe" -and (Test-Path $conf) -and ($Server -or $Token)) {
    $text = [IO.File]::ReadAllText($conf)
    if ($Server) {
        $text = $text -replace '(?m)^SERVER = .*$', "SERVER = ""$Server""" -replace '(?m)^SERVER_PORT = .*$', "SERVER_PORT = ""$ServerPort"""
    }
    if ($Token) { $text = $text -replace '(?m)^TOKEN = .*$', "TOKEN = ""$Token""" }
    Write-Utf8 $conf $text
    foreach ($f in "syntraf_server_pin", "syntraf_client_token") { Remove-Item -Force (Join-Path $DataDir $f) -ErrorAction SilentlyContinue }
    Write-Host "Réinscription : nouveau serveur ou jeton enregistré ; la clé du serveur sera mémorisée à la prochaine connexion."
}

# Réinstallation dans un autre préfixe sans -Purge : la configuration est gardée, et avec elle le chemin d'iperf3 de
# l'ancien préfixe (la sonde sortait en code 79 en boucle : « DOES IPERF BINARY ... EXIST : NO »). Seul un chemin qui
# est celui de l'iperf3 livré (<dossier>\bin\iperf3v.exe, ce que cet installateur écrit) est remplacé, et seulement si
# ce fichier n'existe plus ou appartient visiblement à une installation SYNTRAF (son dossier bin est à côté de
# app\syntraf.py) ; un iperf3v.exe choisi par l'utilisateur ailleurs (D:/outils/bin/iperf3v.exe), un autre nom ou
# "DISABLE" ne sont jamais touchés.
function Update-IperfPath([string]$ConfPath, [string]$NewPath) {
    $text = [IO.File]::ReadAllText($ConfPath)
    $pattern = '(?m)^(\s*IPERF3_BINARY_PATH\s*=\s*")([^"\r\n]*[\\/]bin[\\/]iperf3v\.exe)(")'
    $new = [regex]::Replace($text, $pattern, { param($m)
        $old = $m.Groups[2].Value
        $ours = $true
        try {
            if (Test-Path -LiteralPath $old) {
                $root = [IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($old))
                $ours = [bool]$root -and (Test-Path -LiteralPath (Join-Path $root "app\syntraf.py"))
            }
        } catch { $ours = $false }
        if ($ours) { $m.Groups[1].Value + $NewPath + $m.Groups[3].Value } else { $m.Value }
    }, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($new -cne $text) { Write-Utf8 $ConfPath $new }
}

# Mode utilisateur : la sonde annonce qu'elle ne reçoit aucune connexion (pare-feu d'un poste géré, sans admin)
$noInboundLine = "NO_INBOUND = true  # installée sans droits admin : aucune connexion entrante"
$noInbound = if ($userMode) { "`n$noInboundLine" } else { "" }
if (-not (Test-Path $conf)) {
    $iperfToml = $iperf.Replace("\", "/")
    if ($role -eq "probe") {
        if (-not $Uid) {
            # mode utilisateur : une sonde par utilisateur du poste, donc poste-utilisateur (sinon collision)
            $Uid = if ($userMode) { "$($env:COMPUTERNAME)-$($env:USERNAME)" } else { $env:COMPUTERNAME }
            # -creplace : -replace ignore la casse et laisserait passer İ (U+0130) ou K (U+212A) ; le serveur
            # n'accepte que l'ASCII, 4 à 50 caractères
            $Uid = $Uid -creplace "[^A-Za-z0-9_-]", "_"
            $Uid = $Uid.PadRight(4, "_")
            $Uid = $Uid.Substring(0, [Math]::Min(50, $Uid.Length))
        }
        $text = @"
# Sonde SYNTRAF ($version). Ses flux viennent du serveur ; ici, seulement comment le joindre.
[CLIENT]
CLIENT_UID = "$Uid"
SERVER = "$Server"
SERVER_PORT = "$ServerPort"
TOKEN = "$Token"$noInbound

[GLOBAL]
IPERF3_BINARY_PATH = "$iperfToml"
LOG_TO = "file"
LOG_LEVEL = "INFO"
"@
    } else {
        $labToken = New-Secret 24
        $today = Get-Date -Format "yyyy-MM-dd"
        $metricsLine = ""; $dbBlock = ""
        if ($stack) {
            $metricsLine = 'METRICS_ALLOW = "127.0.0.1"  # le VictoriaMetrics local lit /metrics'
            $dbBlock = @"
# VictoriaMetrics installé avec SYNTRAF
[[DATABASE]]
DB_UID = "VICTORIAMETRICS"
DB_ENGINE = "VictoriaMetrics"
DB_SERVER = "127.0.0.1"
DB_PORT = "8428"
DB_SERVER_USE_SSL = false
"@
        }
        $text = @"
# Serveur SYNTRAF ($version). Le reste se règle dans l'interface web (https://<ce serveur>:$WebuiPort).
[SERVER]
BIND_ADDRESS = "0.0.0.0"
SERVER_PORT = "$ServerPort"
WEBUI_PORT = "$WebuiPort"
WEBUI_TLS = true
$metricsLine

# Jeton d'enrôlement des sondes (install.ps1 -Token sur chaque sonde) ; gérable ensuite dans Server > Tokens
[SERVER.TOKEN]
$today = "$labToken"

$dbBlock

# Profils de départ (page Profils) : un mesh group en choisit un au lieu de saisir ses valeurs
[[IPERF3_PROFILE]]
UID = "VOIX_G711"
DESCRIPTION = "Téléphonie standard (G.711, 20 ms)"
BANDWIDTH = "87K"
DSCP = "46"
PACKET_SIZE = "172"
INTERVAL = "1"
CODEC = "G711"

[[IPERF3_PROFILE]]
UID = "VOIX_G729"
DESCRIPTION = "Téléphonie compressée (G.729, 20 ms)"
BANDWIDTH = "31K"
DSCP = "46"
PACKET_SIZE = "32"
INTERVAL = "1"
CODEC = "G729"

[[IPERF3_PROFILE]]
UID = "VIDEO"
DESCRIPTION = "Vidéoconférence (AF41)"
BANDWIDTH = "2M"
DSCP = "34"
PACKET_SIZE = "1200"
INTERVAL = "1"

[[IPERF3_PROFILE]]
UID = "DONNEES"
DESCRIPTION = "Trafic ordinaire (best effort)"
BANDWIDTH = "1M"
DSCP = "0"
PACKET_SIZE = "1400"
INTERVAL = "1"

[[IPERF3_PROFILE]]
UID = "LIEN_FAIBLE"
DESCRIPTION = "Liens lents ou facturés : Starlink, LTE/5G"
BANDWIDTH = "64K"
DSCP = "0"
PACKET_SIZE = "1200"
INTERVAL = "1"

[GLOBAL]
IPERF3_BINARY_PATH = "$iperfToml"
LOG_TO = "file"
LOG_LEVEL = "INFO"
"@
    }
    Write-Utf8 $conf $text
    if ($userMode) {
        # Lisible du seul utilisateur et de SYSTEM (contient un jeton)
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        icacls $conf /inheritance:r /grant:r "*${me}:F" "*S-1-5-18:F" | Out-Null
    } else {
        # Lisible des seuls administrateurs et de SYSTEM (contient un jeton)
        icacls $conf /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" | Out-Null
    }
} elseif ($userMode -and -not (Select-String -Path $conf -Pattern '^\s*NO_INBOUND\s*=' -Quiet)) {
    # Réinstallation en mode utilisateur d'une config qui ne l'annonce pas encore
    $lines = [Collections.Generic.List[string]](Get-Content -LiteralPath $conf -Encoding UTF8)
    $at = $lines.IndexOf("[CLIENT]")
    if ($at -ge 0) { $lines.Insert($at + 1, $noInboundLine); Write-Utf8 $conf (($lines -join "`r`n") + "`r`n") }
}
if (Test-Path $conf) { Update-IperfPath $conf $iperf.Replace("\", "/") }

# Lanceur : la tâche planifiée ne sait pas fixer de variable d'environnement. Il relance le superviseur s'il meurt
# (tué, plantage de Python) : RestartCount ne couvre que l'échec du lancement, la tâche serait restée arrêtée jusqu'au
# redémarrage de Windows (B407, VM du lab, 2026-12-16). Arrêts voulus (DELIBERATE_EXITS de lib/st_updater.py) : fin.
# Avant la relance : orphelins de ce préfixe arrêtés (python, iperf3 : l'enfant d'un superviseur tué continuait et
# faisait refuser le nouveau) ; attente de 10 s doublée à chaque relance jusqu'à 300 s, remise à 10 s si le superviseur
# a tourné au moins SYNTRAF_STABLE_S (600 s) avant de mourir (sinon, après quelques morts espacées de semaines, chaque
# relance attendait 5 min ; secondes comptées depuis 2023, set /a étant limité à 32 bits) ; pause par ping (« timeout »
# échoue sans console), PowerShell si ping échoue. Les quatre premières lignes sont celles d'avant B407 et la boucle
# vient après : le superviseur l'ajoute ainsi aux lanceurs déjà installés pendant que cmd.exe les exécute (il lit le
# fichier au fil de l'eau). Même texte que st_updater.launcher_tail.
$launcher = Join-Path $Prefix "syntraf-service.cmd"
$cmdLine = "`"$py`" `"$Prefix\app\syntraf.py`" -c `"$conf`" -l `"$logDir`""
$q = $Prefix -replace "'", "''"
$launcherText = @"
@echo off
set SYNTRAF_BASE_DIR=$dataSub
cd /d "$dataSub"
$cmdLine
:check
set code=%ERRORLEVEL%
rem SYNTRAF B407: relance du superviseur sauf arret voulu (0, 2, 78)
if %code%==0 exit /b 0
if %code%==2 exit /b 2
if %code%==78 exit /b 78
if not defined SYNTRAF_WAIT set SYNTRAF_WAIT=10
if not defined SYNTRAF_STABLE_S set SYNTRAF_STABLE_S=600
powershell -NoProfile -NonInteractive -Command "Get-Process python, iperf3* -ErrorAction SilentlyContinue | Where-Object { `$_.Path -like '$q\*' } | Stop-Process -Force -ErrorAction SilentlyContinue"
set SYNTRAF_NOW=
for /f %%t in ('powershell -NoProfile -NonInteractive -Command "[DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 1700000000"') do set SYNTRAF_NOW=%%t
set SYNTRAF_RAN=0
if defined SYNTRAF_NOW if defined SYNTRAF_START set /a SYNTRAF_RAN=SYNTRAF_NOW-SYNTRAF_START
if %SYNTRAF_RAN% geq %SYNTRAF_STABLE_S% set SYNTRAF_WAIT=10
set /a SYNTRAF_PINGS=SYNTRAF_WAIT+1
ping -n %SYNTRAF_PINGS% 127.0.0.1 >nul || powershell -NoProfile -NonInteractive -Command "Start-Sleep %SYNTRAF_WAIT%"
set SYNTRAF_START=
if defined SYNTRAF_NOW set /a SYNTRAF_START=SYNTRAF_NOW+SYNTRAF_WAIT
set /a SYNTRAF_WAIT=SYNTRAF_WAIT*2
if %SYNTRAF_WAIT% gtr 300 set SYNTRAF_WAIT=300
$cmdLine
goto check
"@
Write-CmdFile $launcher $launcherText $cmdEncoding

if ($userMode) {
    # Démarrage à l'ouverture de session : raccourci du dossier Démarrage, pythonw.exe (aucune fenêtre)
    Copy-Item "$here\payload\syntraf-user.pyw" (Join-Path $Prefix "syntraf-user.pyw") -Force
    $lnk = Join-Path (Get-UserStartup) "SYNTRAF probe.lnk"
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    $shortcut.TargetPath = Join-Path $Prefix "python\pythonw.exe"
    $shortcut.Arguments = "`"$Prefix\syntraf-user.pyw`" `"$dataSub`" -c `"$conf`" -l `"$logDir`""
    $shortcut.WorkingDirectory = $dataSub
    $shortcut.WindowStyle = 7
    $shortcut.Description = "SYNTRAF probe $version"
    $shortcut.Save()
    New-Item -ItemType File -Force (Join-Path $Prefix "USER_MODE") | Out-Null
    Start-Process -FilePath $lnk
}

# Icône de la zone de notification (information seulement : état de la sonde, lu dans app\status.json, dossier des
# données de la sonde supervisée) : à
# l'ouverture de session de l'utilisateur (mode utilisateur) ou de tous les utilisateurs (service), par pythonw.exe
if ($role -eq "probe" -and -not $NoService) {
    Copy-Item "$here\payload\syntraf-tray.pyw" (Join-Path $Prefix "syntraf-tray.pyw") -Force
    $startup = if ($userMode) { (Get-UserStartup) } else { [Environment]::GetFolderPath("CommonStartup") }
    $trayLnk = Join-Path $startup "SYNTRAF probe tray.lnk"
    # service : le raccourci d'une installation en mode utilisateur au même préfixe (ou disparue) est retiré ; celui
    # d'une installation en mode utilisateur encore présente ailleurs reste (elle a sa propre icône)
    if (-not $userMode) { Remove-TrayShortcut (Get-UserStartup) }
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($trayLnk)
    $shortcut.TargetPath = Join-Path $Prefix "python\pythonw.exe"
    $shortcut.Arguments = "`"$Prefix\syntraf-tray.pyw`" `"$Prefix\app\status.json`" `"$logDir`""
    $shortcut.WorkingDirectory = $Prefix
    $shortcut.Description = "SYNTRAF probe $version (notification area icon)"
    $shortcut.Save()
    # tout de suite, sans élévation : par l'Explorateur de la session, pas avec le jeton administrateur de
    # l'installation ; seulement s'il y a un bureau (pas par SSH, WinRM ni un outil de déploiement en SYSTEM)
    $session = (Get-Process -Id $PID).SessionId
    if ($session -ne 0 -and (Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })) {
        Start-Process -FilePath "explorer.exe" -ArgumentList "`"$trayLnk`""
    }
}
if ($role -eq "probe" -and $NoService) {
    # sans service ni lanceur, rien ne tourne à afficher : pas d'icône ; celle d'une installation précédente est retirée
    foreach ($folder in (Get-UserStartup), [Environment]::GetFolderPath("CommonStartup")) {
        Remove-TrayShortcut $folder
    }
}

if (-not $NoService -and -not $userMode) {
    $launchers = @{ $task = $launcher }
    if ($stack) {
        $launchers["SYNTRAF victoriametrics"] = Join-Path $Prefix "run-victoriametrics.cmd"
        $launchers["SYNTRAF grafana"] = Join-Path $Prefix "run-grafana.cmd"
    }
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    foreach ($t in $tasks) {
        $action = New-ScheduledTaskAction -Execute $launchers[$t]
        Register-ScheduledTask -TaskName $t -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
            -Description "SYNTRAF $role $version" -Force | Out-Null
        Start-ScheduledTask -TaskName $t
    }
}

Write-Host ""
$shortcutRemoved = $false
if (-not $userMode) { $shortcutRemoved = Remove-ReplacedUserShortcut (@($userPrefixes) + @(if ($userShortcutHere) { $Prefix })) }
foreach ($previous in $previousPrefixes) {
    Write-Host (Get-PreviousInstallLine $previous ($userPrefixes -contains $previous) (($userPrefixes -contains $previous) -and $shortcutRemoved))
}
Write-Host "SYNTRAF $role $version installé."
Write-Host "  code       : $Prefix"
Write-Host "  config     : $conf"
Write-Host "  données    : $dataSub"
Write-Host "  journaux   : $logDir"
Write-Host "  iperf3     : $iperf"
if ($userMode) {
    Write-Host "  démarrage  : $lnk"
    Write-Host "Sonde installée pour $env:USERNAME : elle démarre à chaque ouverture de session et mesure tant que la session est ouverte."
    Write-Host "Elle n'ouvre aucun port : elle mesure elle-même les deux sens (serveur 0.45.298 ou plus récent ; sinon cocher Behind NAT dans sa fiche)."
} elseif ($NoService) { Write-Host "  démarrer   : $((Get-ChildItem $Prefix -Filter *.cmd | ForEach-Object FullName) -join ' ')" }
else { Write-Host "  services   : tâches planifiées $(($tasks | ForEach-Object { "« $_ »" }) -join ', ')" }
if ($role -eq "server") {
    Write-Host "  interface  : https://<ce serveur>:$WebuiPort (mot de passe admin initial : $conf.initial_admin_password)"
    if ($stack) { Write-Host "  grafana    : http://<ce serveur>:$GrafanaPort (admin ; mot de passe : $(Join-Path $DataDir 'grafana-admin-password'))" }
    $tok = (Select-String -Path $conf -Pattern '^\d{4}-\d{2}-\d{2} = "(.+)"' | Select-Object -First 1)
    if ($tok) { Write-Host "  jeton des sondes : $($tok.Matches[0].Groups[1].Value)" }
}
