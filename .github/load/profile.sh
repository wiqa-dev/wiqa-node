#!/usr/bin/env bash
# Where one user's order spends its time: bash profile.sh <library>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); lib=$1; work=$(mktemp -d); cd "$work"
cp "$here/node.js" app.js; npm init -y >/dev/null; npm install --silent express@5
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('shop.db')
db.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
db.executemany('INSERT INTO p VALUES (?,?,?)', [(i, f'منتج رقم {i}', 'x') for i in range(1, 2001)]); db.commit()
PY
echo '{"name":"منتج رقم 7","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك '"'بسرعة'"'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}' > order.json
for mode in none new; do
  MODE=$mode WIQA_DIR=$lib DB=$work/shop.db WIQA_SINGLE_PROCESS=1 node --cpu-prof --cpu-prof-interval 100 --cpu-prof-dir="$work/$mode" app.js 18099 & pid=$!
  sleep 1
  oha --no-tui -z 10s -c 1 -m POST -T application/json -D order.json 'http://127.0.0.1:18099/order?n=5' | grep -E 'Average|50.00%|Success'
  kill -TERM $pid; wait $pid || true
  echo "== $mode"; node "$here/top.js" "$work/$mode" 45
done
