#!/bin/sh
# Validation de bout en bout de la relève du superviseur, DANS UN CONTENEUR JETABLE (voir
# lab/tests/test_supervisor_handover_docker.py, qui prépare /stage et lit la sortie).
#
#   /stage/base/             installation « 0.45.46 » (git archive e465aa7 : syntraf.py, lib/) + releases/rel1 (code à
#                            tester) + releases/state.json (rel1 courante et confirmée)
#   /stage/config.toml       configuration de sonde minimale, serveur injoignable
#
# Le « service » est une boucle shell (comme systemd Restart=always, RestartSec=2) qui lance toujours
# « python base/syntraf.py » ; SYNTRAF_SUPERVISOR_RESTARTER=1 déclare ce relanceur, la relève est tentée après 5 s.
# Sortie : une chronologie, puis des lignes « RESULT clé=valeur ».
set -u
OBSERVE_S=${OBSERVE_S:-60}
cp -a /stage /work
mkdir -p /work/logs
cd /work
export SYNTRAF_SUPERVISOR_RESTARTER=1 SYNTRAF_SUPERVISOR_UPGRADE_AFTER_S=5

(
    while true; do
        echo "$(date +%s) service: starts the supervisor" >> /work/service.log
        python /work/base/syntraf.py -c /work/config.toml -l /work/logs >> /work/out.log 2>&1
        echo "$(date +%s) service: supervisor exited with $?" >> /work/service.log
        sleep 2
    done
) &

t0=$(date +%s)
while [ $(( $(date +%s) - t0 )) -lt "$OBSERVE_S" ]; do
    sleep 5
    echo "t+$(( $(date +%s) - t0 ))s starts=$(grep -c 'starts the supervisor' /work/service.log)" \
        "base_version=$(grep -h '^SUPERVISOR_VERSION' /work/base/lib/st_updater.py || echo absent)"
done

echo "----- service.log"; cat /work/service.log
echo "----- state.json"; cat /work/base/releases/state.json; echo
echo "----- journaux de SYNTRAF (relève)"
grep -rhE "SUPERVISOR|supervisor" /work/logs /work/out.log 2>/dev/null | sort -u | head -20
echo "----- processus"
ps -eo pid,ppid,args | grep -E "syntraf.py" | grep -v grep

supervisors=$(ps -eo args | grep -E "python /work/base/syntraf.py" | grep -v grep | wc -l)
children=$(ps -eo args | grep -E "python .*releases/rel1/syntraf.py" | grep -v grep | wc -l)
child_pid=$(ps -eo pid,args | grep -E "python .*releases/rel1/syntraf.py" | grep -v grep | awk '{print $1}' | head -1)
child_env=$(tr '\0' '\n' < "/proc/$child_pid/environ" 2>/dev/null | grep '^SYNTRAF_SUPERVISOR_VERSION=' || echo none)
echo "RESULT starts=$(grep -c 'starts the supervisor' /work/service.log)"
echo "RESULT exits_76=$(grep -c 'exited with 76' /work/service.log)"
echo "RESULT exits_other=$(grep 'exited with' /work/service.log | grep -vc 'exited with 76')"
echo "RESULT attempts=$(grep -rhE 'SUPERVISOR UPGRADE 1 -> [0-9]+' /work/logs /work/out.log 2>/dev/null | sort -u | wc -l)"
echo "RESULT base_version=$(grep -h '^SUPERVISOR_VERSION' /work/base/lib/st_updater.py | tr -d ' ' || echo absent)"
echo "RESULT backups=$(ls /work/base/lib/*.bak 2>/dev/null | wc -l)"
echo "RESULT backup_is_old=$(grep -c '^SUPERVISOR_VERSION' /work/base/lib/st_updater.py.bak 2>/dev/null || true)"
echo "RESULT supervisors_running=$supervisors"
echo "RESULT children_running=$children"
echo "RESULT child_env=$child_env"
echo "RESULT state_current=$(python -c "import json; s=json.load(open('/work/base/releases/state.json')); u=json.load(open('/work/base/releases/supervisor_upgrade.json')); print(s['current'], s['pending'], u)")"
