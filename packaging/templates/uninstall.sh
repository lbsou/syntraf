#!/bin/sh
# Désinstallation de SYNTRAF (serveur ou sonde). --purge efface aussi la configuration, les données et les journaux.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROLE=$(cat "$HERE/payload/ROLE")
OS=$(uname -s)
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
# S016 : sous le superviseur, SYNTRAF range ses données persistantes dans <préfixe>/app (crypto/ : clés X509 épinglées,
# clés RSA iperf3, certificats web ; paths.json ; reachability.json ; host_selftests.json). Sans --purge elles sont mises à l'abri par
# renommage (même volume : droits conservés, aucune copie) dans <préfixe>/.syntraf-preserved (0700), le reste de
# <préfixe> est supprimé, et la prochaine installation les remet dans <préfixe>/app. Règle de conflit (la même que
# install.sh) : un élément présent dans app est celui EN SERVICE et gagne ; si .syntraf-preserved contient déjà le même
# élément, celui-ci y est écarté en <élément>.old-<horodatage> (jamais effacé, avertissement) ; sauf si le marqueur
# .install-in-progress d'une installation interrompue est là : l'élément conservé gagne alors aussi. Une erreur arrête
# le script avant toute suppression (set -e). --purge supprime <préfixe> entièrement. Ce bloc précède le retrait des
# services : check_preserved_dir doit refuser AVANT d'y toucher.
APP_DATA="crypto paths.json reachability.json host_selftests.json"

app_has() { [ -e "$1" ] || [ -L "$1" ]; }

preserve_app_data() {
    pad_app=$1/app; pad_keep=$1/.syntraf-preserved
    for pad_item in $APP_DATA; do
        app_has "$pad_app/$pad_item" || continue
        ( umask 077; mkdir -p "$pad_keep" )
        if app_has "$pad_keep/$pad_item"; then
            pad_old=$pad_keep/$pad_item.old-$(date +%Y%m%d-%H%M%S); pad_n=1
            while app_has "$pad_old"; do pad_n=$((pad_n + 1)); pad_old=$pad_keep/$pad_item.old-$(date +%Y%m%d-%H%M%S)-$pad_n; done
            if app_has "$pad_keep/.install-in-progress"; then
                # installation précédente interrompue : l'élément d'app est né du redémarrage du service sans identité,
                # l'élément conservé est celui que les sondes connaissent : il gagne, celui d'app est écarté à sa place
                mv "$pad_app/$pad_item" "$pad_old"
                echo "Attention : installation précédente interrompue ; $pad_item conservé dans $pad_keep est gardé, celui de $pad_app est écarté sous $pad_old" >&2
                continue
            fi
            mv "$pad_keep/$pad_item" "$pad_old"
            echo "Attention : $pad_item de $pad_app est celui en service ; celui qui était conservé dans $pad_keep est écarté sous $pad_old" >&2
        fi
        mv "$pad_app/$pad_item" "$pad_keep/$pad_item"
    done
}

# .syntraf-preserved doit être un dossier : un fichier ou un lien (même vers un dossier) y ferait échouer la mise à
# l'abri après coup. À appeler AVANT de toucher aux services ou au moindre fichier.
check_preserved_dir() {
    cpd_keep=$1/.syntraf-preserved
    if { [ -e "$cpd_keep" ] || [ -L "$cpd_keep" ]; } && { [ -L "$cpd_keep" ] || [ ! -d "$cpd_keep" ]; }; then
        echo "Erreur : $cpd_keep existe mais n'est pas un dossier (fichier ou lien) ; il doit recevoir l'identité à garder. Le déplacer ou le supprimer à la main, puis relancer. Rien n'a été modifié." >&2
        exit 1
    fi
}

# Les <élément>.old-* écartés par la règle de conflit ne sont jamais effacés (clés privées possibles) : les signaler
report_old_copies() {
    roc_list=
    for roc_f in "$1"/.syntraf-preserved/*.old-*; do
        app_has "$roc_f" || continue
        roc_list=${roc_list:+$roc_list, }$roc_f
    done
    if [ -n "$roc_list" ]; then
        echo "Anciennes copies écartées : $roc_list, à supprimer à la main si inutiles (elles peuvent contenir des clés privées)."
    fi
}

# Supprime tout <préfixe> sauf .syntraf-preserved (le « / » final : find ne descend pas dans un préfixe qui est un lien)
remove_prefix_keeping_preserved() {
    [ -d "$1" ] || return 0
    find "$1/" -mindepth 1 -maxdepth 1 ! -name .syntraf-preserved -exec rm -rf {} +
    rmdir "$1" 2>/dev/null || true
}

if [ "$OS" = Darwin ]; then PREFIX=/usr/local/syntraf-$ROLE; else PREFIX=/opt/syntraf-$ROLE; fi
[ "$PURGE" = 1 ] || check_preserved_dir "$PREFIX"
if [ "$OS" = Darwin ]; then
    CONF_DIR=/usr/local/etc/syntraf-$ROLE
    DATA_DIR=/usr/local/var/syntraf-$ROLE; LOG_DIR=/usr/local/var/log/syntraf-$ROLE
    for c in syntraf-$ROLE syntraf-grafana syntraf-victoriametrics; do
        launchctl bootout "system/org.syntraf.$c" 2>/dev/null || true
        rm -f "/Library/LaunchDaemons/org.syntraf.$c.plist"
    done
else
    CONF_DIR=/etc/syntraf-$ROLE
    DATA_DIR=/var/lib/syntraf-$ROLE; LOG_DIR=/var/log/syntraf-$ROLE
    if [ -d /run/systemd/system ]; then
        for c in syntraf-$ROLE syntraf-grafana syntraf-victoriametrics; do
            systemctl disable --now "$c" 2>/dev/null || true
            rm -f "/etc/systemd/system/$c.service"
        done
        systemctl daemon-reload
    elif command -v rc-service >/dev/null 2>&1; then
        for c in syntraf-$ROLE syntraf-grafana syntraf-victoriametrics; do
            [ -f "/etc/init.d/$c" ] || continue
            rc-service "$c" stop 2>/dev/null || true
            rc-update del "$c" default 2>/dev/null || true
            rm -f "/etc/init.d/$c"
        done
    fi
fi
if [ "$PURGE" = 1 ]; then
    rm -rf "$PREFIX"
    rm -rf "$CONF_DIR" "$DATA_DIR" "$LOG_DIR"
    echo "SYNTRAF $ROLE désinstallé (configuration, données et journaux effacés)."
else
    preserve_app_data "$PREFIX"
    rm -f "$PREFIX/.syntraf-preserved/.install-in-progress"     # conflit résolu : le marqueur d'une installation interrompue n'a plus lieu d'être
    remove_prefix_keeping_preserved "$PREFIX"
    if [ -d "$PREFIX/.syntraf-preserved" ]; then
        echo "SYNTRAF $ROLE désinstallé. Gardés : $CONF_DIR, $DATA_DIR, $LOG_DIR ; identité et état gardés dans $PREFIX/.syntraf-preserved, remis en place par la prochaine installation ; --purge pour tout effacer."
        report_old_copies "$PREFIX"
    else
        echo "SYNTRAF $ROLE désinstallé. Gardés : $CONF_DIR, $DATA_DIR, $LOG_DIR (--purge pour les effacer)."
    fi
fi
