#!/usr/bin/env node
// Local forwarder for brokered HTTP services, so any HTTP client can use them through a plain
// local URL such as http://127.0.0.1:9801/. It listens on 127.0.0.1 only, adds the session's
// X-Warpgate-Ticket header and passes each request on to Warpgate, which adds the real
// credential. It holds tickets, never credentials, and logs neither.
//
//   node forward.js ROUTES.json [READY_FILE]
//
// ROUTES.json (written by `glovebox run`): a list of {port, ticket, host?, strip_auth?}.
// Routes on the same port are told apart by the Host header; a route without host is the
// default. strip_auth drops the client's own Authorization header (gh always sends one).
'use strict';
const fs = require('fs');
const http = require('http');
const https = require('https');

const routes = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const readyFile = process.argv[3];
// Warpgate's certificate is self-signed and it is reached on the internal network only,
// as with `curl -k`. A dedicated agent also keeps NODE_USE_ENV_PROXY from sending it to the proxy.
const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });
const DROP = new Set(['connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade', 'host', 'x-warpgate-ticket']);

function copyHeaders(from) {
  const out = {};
  for (const [k, v] of Object.entries(from)) if (!DROP.has(k)) out[k] = v;
  return out;
}

function forward(route, req, res) {
  const headers = copyHeaders(req.headers);
  if (route.strip_auth) delete headers.authorization;
  headers['x-warpgate-ticket'] = route.ticket;
  const up = https.request({ host: 'warpgate', port: 8888, method: req.method, path: req.url, headers, agent }, (r) => {
    res.writeHead(r.statusCode, copyHeaders(r.headers));
    r.pipe(res);
  });
  up.on('error', (e) => {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' });
    res.end(`glovebox forwarder: cannot reach the broker (${e.code || 'error'})\n`);
  });
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });
  req.pipe(up);
}

const byPort = new Map();
for (const r of routes) byPort.set(r.port, [...(byPort.get(r.port) || []), r]);
let waiting = byPort.size;
const started = () => { if (--waiting <= 0 && readyFile) fs.writeFileSync(readyFile, ''); };
if (waiting === 0) started();
for (const [port, list] of byPort) {
  const server = http.createServer((req, res) => {
    const host = (req.headers.host || '').replace(/:\d+$/, '').toLowerCase();
    const route = list.find((r) => r.host === host) || list.find((r) => !r.host);
    if (!route) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end(`glovebox forwarder: no service on port ${port} for host ${host}\n`);
      return;
    }
    forward(route, req, res);
  });
  server.requestTimeout = 0;   // a large git push may take longer than Node's default 5 minutes
  server.on('error', (e) => { console.error(`glovebox forwarder: port ${port}: ${e.code}`); started(); });
  server.listen(port, '127.0.0.1', started);
}
