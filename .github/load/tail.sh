#!/usr/bin/env bash
# Why does one request in a hundred wait for seconds at 1000 connections? The same app without Wiqa, but as slow as with it (BUSY ms of
# work per request), and the app with Wiqa when the system, not Node, hands out the connections.
set -euo pipefail
NEW=$(cd "$1" && pwd); APP=$(cd "$(dirname "$0")" && pwd)/tail.js; W=$(mktemp -d); cd "$W"; export DB=$W/shop.db
npm install --no-audit --no-fund --silent express
python3 -c "
import sqlite3,os
d=sqlite3.connect(os.environ['DB']);d.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
d.executemany('INSERT INTO p (name,note) VALUES (?,?)',[(f'منتج رقم {i}','وصف المنتج '*6) for i in range(500)]);d.commit()"
echo '{"name":"منتج رقم 7","note":"من فضلك","items":[{"id":3},{"id":9}]}' > b.json
one() { # <label> <wiqa folder or none> <busy ms> <rr|none>
  WIQA_DIR=$2 BUSY=$3 NODE_CLUSTER_SCHED_POLICY=$4 NODE_PATH=$W/node_modules node "$APP" 21000 & local p=$!
  until curl -s -o /dev/null http://127.0.0.1:21000/; do sleep .2; done
  oha --no-tui --output-format quiet -z 2s -w -c 50 -m POST -H 'content-type: application/json' -D b.json 'http://127.0.0.1:21000/order' >/dev/null
  oha --no-tui --output-format json -z 8s -w -c 1000 --worker-threads 1 -m POST -H 'content-type: application/json' -D b.json --output r.json 'http://127.0.0.1:21000/order' >/dev/null
  python3 -c "
import json,sys
r=json.load(open('r.json'));q=r['latencyPercentiles'];print('| '+' | '.join([sys.argv[1],str(round(r['summary']['requestsPerSec']))]+[str(round(q[k]*1000)) for k in('p50','p95','p99')]+[str(r['statusCodeDistribution'])])+' |')" "$1" >> t.md
  kill $p; wait $p 2>/dev/null || true
}
ulimit -n 8192
echo '| way | requests a second | p50 ms | p95 ms | p99 ms | answers |' > t.md; echo '|---|---|---|---|---|---|' >> t.md
for i in 1 2; do
  one 'no Wiqa' none 0 rr; one 'no Wiqa, 0.5 ms more work' none 0.5 rr; one 'no Wiqa, 1 ms more work' none 1 rr
  one 'Wiqa new' "$NEW" 0 rr; one 'Wiqa new, the system hands out' "$NEW" 0 none; one 'no Wiqa, 1 ms, the system hands out' none 1 none
done
cat t.md | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
