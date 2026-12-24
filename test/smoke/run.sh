#!/bin/sh
# Installs a package of wiqa in an empty folder, next to express and mysql2, and runs app.js on it.
set -e
here=$(cd "$(dirname "$0")" && pwd)
case "$1" in *.tgz) package=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") ;; *) package=$1 ;; esac
folder=$(mktemp -d)
cp "$here/app.js" "$folder"
cd "$folder"
npm init -y > /dev/null
npm install --silent express mysql2
n=0
until npm install --silent --prefer-online "$package"; do # npm needs some minutes to show a new version
  n=$((n + 1)); [ $n -lt 20 ] || exit 1; sleep 30
done
node app.js
