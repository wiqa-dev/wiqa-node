#!/usr/bin/env bash
# One user's order, with each part of wiqa by itself. bash floor.sh <library>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); lib=$1; work=$(mktemp -d); cd "$work"
cp "$here/parts.js" app.js; npm init -y >/dev/null; npm install --silent express@5 wiqa
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('shop.db')
db.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
db.executemany('INSERT INTO p VALUES (?,?,?)', [(i, f'منتج رقم {i}', "وصف 'كبير' " * 3) for i in range(1, 2001)]); db.commit()
PY
echo '{"name":"منتج رقم 7","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك '"'بسرعة'"'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}' > order.json
node --version
for round in 1 2; do for mode in none als guard begin run full published; do
  dir=$lib; [ $mode = published ] && dir=$work/node_modules/wiqa
  flag=; case $mode in frame|nframe) node --experimental-async-context-frame -e 0 2>/dev/null && flag=--experimental-async-context-frame;; esac
  m=${mode/published/full}; MODE=${m/nframe/none} WIQA_DIR=$dir DB=$work/shop.db WIQA_SINGLE_PROCESS=1 node --no-warnings $flag app.js 18098 & pid=$!
  sleep 1
  curl -s -o /dev/null -w "$mode %{http_code}\n" -H 'content-type: application/json' --data-binary @order.json 'http://127.0.0.1:18098/order?n=5'
  echo "$mode $(oha --no-tui -z 5s -c 1 -m POST -T application/json -D order.json 'http://127.0.0.1:18098/order?n=5' | grep -E '50.00%')"
  kill -TERM $pid; wait $pid || true
done; done
