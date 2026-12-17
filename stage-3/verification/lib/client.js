'use strict';

const assert = require('assert');
const http = require('http');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function httpRequest(baseUrl, method, reqPath, opts = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
      }
    }

    const headers = { ...(opts.headers || {}) };
    if (opts.token !== undefined) {
      headers['Authorization'] = `Bearer ${opts.token}`;
    }
    if (opts.idemKey !== undefined) {
      headers['Idempotency-Key'] = opts.idemKey;
    }

    let payload = null;
    if (opts.rawBody !== undefined) {
      payload = typeof opts.rawBody === 'string' ? Buffer.from(opts.rawBody, 'utf8') : opts.rawBody;
      if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
    } else if (opts.body !== undefined) {
      payload = Buffer.from(JSON.stringify(opts.body), 'utf8');
      if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      headers['Content-Length'] = String(payload.length);
    }

    const req = http.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          if (text.length > 0 && (res.headers['content-type'] || '').includes('application/json')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          } else if (text.length > 0 && (text[0] === '{' || text[0] === '[')) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      }
    );

    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await httpRequest(baseUrl, 'GET', '/health');
      if (res.status === 200) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Service at ${baseUrl} did not become healthy within ${timeoutMs}ms`);
}

async function startNodeService(serverEntryPath, opts = {}) {
  const port = opts.port || (await getFreePort());
  const dataDir = opts.dataDir || fs.mkdtempSync(path.join(os.tmpdir(), 'exp-verify3-'));
  const ownDataDir = !opts.dataDir;
  const cwd = path.dirname(path.dirname(serverEntryPath));
  const stdoutChunks = [];
  const stderrChunks = [];

  const child = spawn(process.execPath, [serverEntryPath], {
    cwd,
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ...(opts.env || {}),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (d) => stdoutChunks.push(d.toString('utf8')));
  child.stderr.on('data', (d) => stderrChunks.push(d.toString('utf8')));

  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await waitForHealth(baseUrl, opts.timeoutMs || 15000);
  } catch (err) {
    try {
      child.kill('SIGKILL');
    } catch {}
    throw new Error(
      `${err.message}\nstdout: ${stdoutChunks.join('')}\nstderr: ${stderrChunks.join('')}`
    );
  }

  let stopped = false;
  async function stop(signal = 'SIGTERM') {
    if (stopped) return;
    stopped = true;
    await new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      child.once('exit', () => resolve());
      try {
        child.kill(signal);
      } catch {
        resolve();
      }
      setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill('SIGKILL');
          } catch {}
        }
        resolve();
      }, 3000);
    });
  }

  async function crashKill() {
    if (stopped) return;
    stopped = true;
    await new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      child.once('exit', () => resolve());
      try {
        child.kill('SIGKILL');
      } catch {
        resolve();
      }
      setTimeout(resolve, 3000);
    });
  }

  function cleanupDataDir() {
    if (ownDataDir) {
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  }

  return {
    baseUrl,
    port,
    dataDir,
    child,
    stop,
    crashKill,
    cleanupDataDir,
    logs: () => ({ stdout: stdoutChunks.join(''), stderr: stderrChunks.join('') }),
  };
}

async function acquireStage3Target(opts = {}) {
  if (process.env.EXPOSURE_URL && !opts.requireLocalRestart) {
    const baseUrl = process.env.EXPOSURE_URL.replace(/\/+$/, '');
    await waitForHealth(baseUrl, 15000);
    return {
      baseUrl,
      isExternal: true,
      stop: async () => {},
      cleanupDataDir: () => {},
    };
  }
  const entry = path.resolve(__dirname, '..', '..', 'src', 'server.js');
  if (!fs.existsSync(entry)) {
    throw new Error(`Stage 3 server entrypoint not found at ${entry}`);
  }
  return startNodeService(entry, opts);
}

async function startStage1Target(opts = {}) {
  const entry = path.resolve(__dirname, '..', '..', '..', 'stage-1', 'src', 'server.js');
  if (!fs.existsSync(entry)) {
    throw new Error(`Stage 1 server entrypoint not found at ${entry}`);
  }
  return startNodeService(entry, opts);
}

async function startStage2Target(opts = {}) {
  const entry = path.resolve(__dirname, '..', '..', '..', 'stage-2', 'src', 'server.js');
  if (!fs.existsSync(entry)) {
    throw new Error(`Stage 2 server entrypoint not found at ${entry}`);
  }
  return startNodeService(entry, opts);
}

function assertError(res, expectedStatus, expectedCode, label = '') {
  const prefix = label ? `${label}: ` : '';
  assert.strictEqual(
    res.status,
    expectedStatus,
    `${prefix}expected status ${expectedStatus}, got ${res.status} body=${res.text}`
  );
  assert(res.json && typeof res.json === 'object', `${prefix}expected JSON error body, got ${res.text}`);
  assert(
    res.json.error && typeof res.json.error === 'object',
    `${prefix}expected {error:{code,message}}, got ${res.text}`
  );
  assert.strictEqual(
    res.json.error.code,
    expectedCode,
    `${prefix}expected error.code=${expectedCode}, got ${res.json.error.code} body=${res.text}`
  );
  assert.strictEqual(
    typeof res.json.error.message,
    'string',
    `${prefix}expected error.message string, got ${res.text}`
  );
  assert(res.json.error.message.length > 0, `${prefix}expected non-empty error.message`);
}

let keyCounter = 0;
function nextKey(prefix = 'k') {
  keyCounter += 1;
  return `${prefix}-${Date.now()}-${keyCounter}`;
}

async function resetFleet(baseUrl, spec) {
  const res = await httpRequest(baseUrl, 'POST', '/_test/reset', { body: spec });
  assert.strictEqual(res.status, 204, `reset failed: ${res.status} ${res.text}`);
}

module.exports = {
  getFreePort,
  httpRequest,
  waitForHealth,
  startNodeService,
  acquireStage3Target,
  startStage1Target,
  startStage2Target,
  assertError,
  nextKey,
  resetFleet,
};
