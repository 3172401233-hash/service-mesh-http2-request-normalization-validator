#!/usr/bin/env node
'use strict';

// Offline validator CLI. Reads a JSON scenario from a file argument or stdin:
//   { "headers": [[name, value], ...], "config": { "upstream": {}, "proxy": {}, "routes": [] } }
// Prints the validation report as JSON. No HTTP/2 connection is ever opened.

const fs = require('node:fs');
const { validateRequest } = require('./validate');

function readInput() {
  const arg = process.argv[2];
  if (arg && arg !== '-') {
    return fs.readFileSync(arg, 'utf8');
  }
  return fs.readFileSync(0, 'utf8');
}

function main() {
  const input = JSON.parse(readInput());
  if (!Array.isArray(input.headers)) {
    throw new Error('input must contain a "headers" array of [name, value] pairs');
  }
  const report = validateRequest(input.headers, input.config ?? {});
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
}

try {
  main();
} catch (err) {
  process.stderr.write(`error: ${err.message}\n`);
  process.exitCode = 1;
}
