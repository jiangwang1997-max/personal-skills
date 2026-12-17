#!/bin/bash
# Read-only inspection of a local systemd / Certimate v0.4.40 installation.
# Required: workflow name, staged public chain, live public chain.
# Optional: systemd path and oneshot service names.
set -eu
export LC_ALL=C
if (( $# < 3 )); then
    echo 'Usage: bash inspect_certimate.sh WORKFLOW STAGED_CHAIN LIVE_CHAIN [UNIT ...]' >&2
    exit 2
fi
workflow=$1
staged=$2
live=$3
shift 3
for unit in nginx.service certimate.service "$@"; do
    systemctl show -p Id -p ActiveState -p SubState -p UnitFileState -p Result -- "$unit"
done
ss -H -ltn 'sport = :8090'
for file in "$staged" "$live"; do
    printf '%s\n' "$file"
    openssl x509 -in "$file" -noout -dates -fingerprint -sha256 -ext subjectAltName
done
python3 - "$workflow" <<'PY'
import json, sqlite3, sys
from urllib.request import ProxyHandler, build_opener
with build_opener(ProxyHandler({})).open('http://127.0.0.1:8090/api/health',timeout=5) as r:
    print('Local health HTTP',r.status)
c = sqlite3.connect('file:/var/lib/certimate/pb_data/data.db?mode=ro',uri=True,timeout=3)
c.execute('PRAGMA query_only=ON')
rows=c.execute('SELECT enabled,trigger,triggerCron,lastRunStatus,lastRunTime,graphContent FROM workflow WHERE name=?', (sys.argv[1],)).fetchall()
if len(rows)!=1:
    raise SystemExit('Expected one matching workflow, check the installed version and workflow name')
active,trigger,cron,status,last,graph=rows[0]
print('Enabled:',active,'trigger:',trigger,'cron:',cron,'last:',status,last)
for node in json.loads(graph)['nodes']:
    data=node['data']
    config=data.get('config') or {}
    print(node['type'],'disabled:',bool(data.get('disabled')), {k:config[k] for k in ('domains','challengeType','caProvider','provider','skipBeforeExpiryDays','skipOnLastSucceeded') if k in config})
c.close()
PY
