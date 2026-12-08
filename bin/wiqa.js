#!/usr/bin/env node
'use strict';
// npx wiqa report EVENTS_FILE [--month YYYY-MM] [--site NAME] [-o OUTPUT]
const COMMANDS = { report: () => require('../lib/report').main };
const [command, ...rest] = process.argv.slice(2);

if (!COMMANDS[command]) {
  process.stderr.write('usage: npx wiqa report EVENTS_FILE [--month YYYY-MM] [--site NAME] [-o OUTPUT]\n');
  process.exitCode = command === undefined || command === '-h' || command === '--help' ? 0 : 2;
} else {
  COMMANDS[command]()(rest).then((code) => { process.exitCode = code; }, (error) => {
    process.stderr.write(`wiqa report: ${error.message}\n`);
    process.exitCode = 1;
  });
}
