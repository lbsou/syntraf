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
if (-not $userMode) {
    foreach ($task in "SYNTRAF $role", "SYNTRAF grafana", "SYNTRAF victoriametrics") {
        if ($role -ne "server" -and $task -ne "SYNTRAF $role") { continue }
        if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        }
    }
} else {
    # mode utilisateur : le raccourci du dossier Démarrage d'abord (plus de relance à l'ouverture de session)
    $lnk = Join-Path ([Environment]::GetFolderPath("Startup")) "SYNTRAF probe.lnk"
    if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force }
}
Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -like "$Prefix\*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
# S016 : sous le superviseur, SYNTRAF range ses données persistantes dans <préfixe>\app (crypto\ : clés X509 épinglées,
# clés RSA iperf3, certificats web ; paths.json ; reachability.json). Sans -Purge elles sont mises à l'abri par
# déplacement (même volume : renommage, droits et ACL conservés, aucune copie) dans <préfixe>\.syntraf-preserved, le
# reste de <préfixe> est supprimé, et la prochaine installation les remet dans <préfixe>\app. Règle de conflit (la même
# que install.ps1) : un élément présent dans app est celui EN SERVICE et gagne ; si .syntraf-preserved contient déjà le
# même élément, celui-ci y est écarté en <élément>.old-<horodatage> (jamais effacé, avertissement). Une erreur arrête le
# script avant toute suppression. Exception : si .syntraf-preserved\.install-in-progress d'une installation interrompue
# est là, l'élément conservé gagne aussi (celui d'app est écarté en .old-*). -Purge supprime <préfixe> entièrement.
function Get-AppDataItems { "crypto", "paths.json", "reachability.json" }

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
