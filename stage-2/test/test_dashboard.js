'use strict';

const assert = require('assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { createApp } = require('../src/server');

function httpReq(port, method, urlPath, { token, idemKey, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : '';
    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    if (idemKey) headers['Idempotency-Key'] = idemKey;
    if (payload.length > 0) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const r = http.request({ hostname: '127.0.0.1', port, method, path: urlPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        text: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    r.on('error', reject);
    if (payload.length > 0) r.write(payload);
    r.end();
  });
}

// Minimal DOM harness to execute the embedded dashboard <script> against a real live HTTP server
class MiniElement {
  constructor(tag, attrs = {}) {
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this.children = [];
    this.parentNode = null;
    this.hidden = 'hidden' in attrs;
    this.textContent = '';
    this.value = attrs.value || '';
    this.className = attrs.class || '';
    this.listeners = new Map();
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'hidden') this.hidden = true;
  }
  getAttribute(k) {
    return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
  }
  appendChild(child) {
    if (child.tagName === '#FRAGMENT') {
      for (const c of child.children) this.appendChild(c);
      child.children = [];
      return child;
    }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    this.children = [];
    for (const n of nodes) this.appendChild(n);
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatch(type, ev = {}) {
    const fns = this.listeners.get(type) || [];
    for (const fn of fns) fn({ preventDefault() {}, ...ev });
  }
  isVisible() {
    let cur = this;
    while (cur) {
      if (cur.hidden) return false;
      cur = cur.parentNode;
    }
    return true;
  }
  findByTestId(tid) {
    if (this.getAttribute('data-testid') === tid) return this;
    for (const c of this.children) {
      const f = c.findByTestId(tid);
      if (f) return f;
    }
    return null;
  }
  findAllByTestIdPrefix(prefix, out = []) {
    const tid = this.getAttribute('data-testid');
    if (tid && tid.startsWith(prefix)) out.push(this);
    for (const c of this.children) c.findAllByTestIdPrefix(prefix, out);
    return out;
  }
}

async function flushMicrotasks() {
  for (let i = 0; i < 15; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
}

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'exp-s2-dash-'));
  const app = createApp(tmpDir);
  await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const port = app.server.address().port;

  try {
    // 1. Verify HTTP contract on /dashboard
    const dashRes = await httpReq(port, 'GET', '/dashboard');
    assert.strictEqual(dashRes.status, 200);
    assert(dashRes.headers['content-type'].includes('text/html'));
    const html = dashRes.text;

    // Must load NOTHING from any other host!
    assert(!/https?:\/\//i.test(html), 'Dashboard HTML must not reference any external http(s) URL');
    assert(!/\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(html), 'Dashboard HTML must not reference protocol-relative URLs');

    // Non-GET -> 405
    assert.strictEqual((await httpReq(port, 'POST', '/dashboard', { body: {} })).status, 405);

    // Check required static data-testid attributes exist in HTML
    for (const tid of [
      'dashboard-token', 'dashboard-open', 'dashboard-refresh', 'dashboard-error',
      'summary-day', 'summary-open-exposures', 'summary-overdue', 'summary-exploited-open', 'summary-risk',
      'exposures-ecosystem', 'exposures',
    ]) {
      assert(html.includes(`data-testid="${tid}"`), `Missing static data-testid="${tid}" in dashboard HTML`);
    }

    // Check select options values are "", "plain", "wren", "heron", "crane"
    for (const val of ['', 'plain', 'wren', 'heron', 'crane']) {
      assert(html.includes(`<option value="${val}">`), `Missing option value="${val}" in exposures-ecosystem`);
    }

    // 2. Populate realistic fleet with > 50 exposures across multiple ecosystems and states (open, overdue, exploited)
    const teams = [{ team_id: 't1', token: 'tok-t1' }];
    const deployments = [];
    for (let i = 0; i < 20; i++) {
      deployments.push({
        deployment_id: `d${String(i).padStart(2, '0')}`,
        team_id: 't1',
        criticality: 3,
        windows: [0, 1, 2, 3, 4, 5, 6],
      });
    }
    assert.strictEqual((await httpReq(port, 'POST', '/_test/reset', {
      body: { teams, deployments, feed_token: 'tok-feed', scanner_token: 'tok-scan', ops_token: 'tok-ops' },
    })).status, 204);

    // Release 4 packages (one per ecosystem)
    const pkgs = [
      ['plain', 'p-plain', '1.0.0'],
      ['wren', 'p-wren', '1.0.0-rc.1'],
      ['heron', 'p-heron', '2.0'],
      ['crane', 'p-crane', '1.2-0'],
    ];
    for (let i = 0; i < pkgs.length; i++) {
      const [eco, pkg, ver] = pkgs[i];
      assert.strictEqual((await httpReq(port, 'POST', '/releases', {
        token: 'tok-feed', idemKey: `r-${i}`,
        body: { ecosystem: eco, package: pkg, version: ver, day: 0 },
      })).status, 201);
    }

    // Scan all 20 deployments running all 4 packages (heron uses alt spelling 2.0.0)
    for (let i = 0; i < 20; i++) {
      assert.strictEqual((await httpReq(port, 'POST', `/deployments/d${String(i).padStart(2, '0')}/scans`, {
        token: 'tok-scan', idemKey: `sc-${i}`,
        body: {
          day: 0,
          packages: [
            { ecosystem: 'plain', package: 'p-plain', version: '1.0.0' },
            { ecosystem: 'wren', package: 'p-wren', version: '1.0.0-rc.1' },
            { ecosystem: 'heron', package: 'p-heron', version: '2.0.0' },
            { ecosystem: 'crane', package: 'p-crane', version: '1.2' },
          ],
        },
      })).status, 200);
    }

    // 4 advisories -> 20 * 4 = 80 open exposures!
    // A1 (heron, sev 95 -> fix_by 7, flagged exploited on day 10 -> state 'exploited')
    // A2 (crane, sev 95 -> fix_by 7, NOT exploited -> on day 10 state 'overdue')
    // A3 (wren, sev 50 -> fix_by 90, NOT exploited -> on day 10 state 'open')
    // A4 (plain, sev 50 -> fix_by 90, NOT exploited -> on day 10 state 'open')
    assert.strictEqual((await httpReq(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'a1',
      body: { advisory_id: 'A1', ecosystem: 'heron', package: 'p-heron', ranges: [{ introduced: '1.0', fixed: '3.0' }], severity: 95, likelihood: 500, day: 0 },
    })).status, 201);
    assert.strictEqual((await httpReq(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'a2',
      body: { advisory_id: 'A2', ecosystem: 'crane', package: 'p-crane', ranges: [{ introduced: '1.0', fixed: '2.0' }], severity: 95, likelihood: 100, day: 0 },
    })).status, 201);
    assert.strictEqual((await httpReq(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'a3',
      body: { advisory_id: 'A3', ecosystem: 'wren', package: 'p-wren', ranges: [{ introduced: '1.0.0-alpha', fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    })).status, 201);
    assert.strictEqual((await httpReq(port, 'POST', '/advisories', {
      token: 'tok-feed', idemKey: 'a4',
      body: { advisory_id: 'A4', ecosystem: 'plain', package: 'p-plain', ranges: [{ introduced: '1.0.0', fixed: '2.0.0' }], severity: 50, likelihood: 100, day: 0 },
    })).status, 201);

    // Flag A1 exploited on day 10 (also advances highestDay to 10 -> A1 exploited+overdue, A2 overdue, A3/A4 open!)
    assert.strictEqual((await httpReq(port, 'POST', '/advisories/A1/exploited', {
      token: 'tok-feed', idemKey: 'ex1', body: { day: 10 },
    })).status, 200);

    // 3. Execute embedded dashboard <script> in VM with live fetch to our server
    const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
    assert(scriptMatch, 'Dashboard HTML must contain inline <script>');

    const root = new MiniElement('div');
    const form = new MiniElement('form', { id: 'auth-form' });
    const tokenInput = new MiniElement('input', { 'data-testid': 'dashboard-token' });
    const openBtn = new MiniElement('button', { 'data-testid': 'dashboard-open' });
    const refreshBtn = new MiniElement('button', { 'data-testid': 'dashboard-refresh' });
    const ecoSelect = new MiniElement('select', { 'data-testid': 'exposures-ecosystem', value: '' });
    const errorBox = new MiniElement('div', { 'data-testid': 'dashboard-error', hidden: '' });
    const fleetSection = new MiniElement('section', { id: 'fleet-section', hidden: '' });
    const elDay = new MiniElement('div', { 'data-testid': 'summary-day' });
    const elOpen = new MiniElement('div', { 'data-testid': 'summary-open-exposures' });
    const elOverdue = new MiniElement('div', { 'data-testid': 'summary-overdue' });
    const elExploited = new MiniElement('div', { 'data-testid': 'summary-exploited-open' });
    const elRisk = new MiniElement('div', { 'data-testid': 'summary-risk' });
    const exposuresBody = new MiniElement('tbody', { 'data-testid': 'exposures' });
    const emptyNote = new MiniElement('div', { id: 'empty-note', hidden: '' });

    root.appendChild(form);
    form.appendChild(tokenInput);
    form.appendChild(openBtn);
    form.appendChild(refreshBtn);
    form.appendChild(ecoSelect);
    root.appendChild(errorBox);
    root.appendChild(fleetSection);
    fleetSection.appendChild(elDay);
    fleetSection.appendChild(elOpen);
    fleetSection.appendChild(elOverdue);
    fleetSection.appendChild(elExploited);
    fleetSection.appendChild(elRisk);
    fleetSection.appendChild(exposuresBody);
    fleetSection.appendChild(emptyNote);

    const byId = {
      'auth-form': form,
      'fleet-section': fleetSection,
      'empty-note': emptyNote,
    };

    const document = {
      getElementById: (id) => byId[id] || null,
      querySelector: (sel) => {
        const m = /^\[data-testid="([^"]+)"\]$/.exec(sel);
        return m ? root.findByTestId(m[1]) : null;
      },
      createElement: (tag) => new MiniElement(tag),
      createDocumentFragment: () => new MiniElement('#FRAGMENT'),
    };

    const liveFetch = async (urlPath, opts = {}) => {
      const r = await httpReq(port, opts.method || 'GET', urlPath, {
        token: opts.headers && opts.headers.Authorization ? opts.headers.Authorization.slice(7) : undefined,
      });
      return {
        ok: r.status >= 200 && r.status < 300,
        status: r.status,
        text: async () => r.text,
      };
    };

    vm.runInNewContext(scriptMatch[1], {
      document,
      fetch: liveFetch,
      encodeURIComponent,
      Promise,
      JSON,
      String,
    });

    // Check initial state BEFORE open: no summary-* or exposure-* visible, errorBox hidden!
    assert.strictEqual(errorBox.isVisible(), false);
    assert.strictEqual(elDay.isVisible(), false);
    assert.strictEqual(exposuresBody.children.length, 0);

    // Try empty token, wrong token, team token, feed token, scanner token -> ALL must show dashboard-error & hide fleet!
    for (const badTok of ['', 'wrong-token', 'tok-t1', 'tok-feed', 'tok-scan']) {
      tokenInput.value = badTok;
      form.dispatch('submit');
      await flushMicrotasks();
      assert.strictEqual(errorBox.isVisible(), true, `Expected error visible for token '${badTok}'`);
      assert(errorBox.textContent.trim().length > 0, `Expected non-empty error message for '${badTok}'`);
      assert.strictEqual(fleetSection.isVisible(), false, `Fleet must be hidden for '${badTok}'`);
      assert.strictEqual(elDay.isVisible(), false);
      assert.strictEqual(exposuresBody.children.length, 0);
    }

    // Now open with valid ops token!
    tokenInput.value = 'tok-ops';
    form.dispatch('submit');
    await flushMicrotasks();

    assert.strictEqual(errorBox.isVisible(), false, 'Error must be hidden on valid ops token');
    assert.strictEqual(fleetSection.isVisible(), true, 'Fleet must be visible');
    assert.strictEqual(elDay.textContent, '10');
    assert.strictEqual(elOpen.textContent, '80');
    assert.strictEqual(elOverdue.textContent, '40');
    assert.strictEqual(elExploited.textContent, '20');
    // Risk = 20*(3*95*10*5) + 20*(3*95*5) + 20*(3*50) + 20*(3*50) = 285000 + 28500 + 3000 + 3000 = 319500
    assert.strictEqual(elRisk.textContent, '319500');

    // First 50 exposures in exact order (d00/A1, d00/A2, d00/A3, d00/A4, d01/A1, ...)
    assert.strictEqual(exposuresBody.children.length, 50);
    const r0 = exposuresBody.children[0];
    assert.strictEqual(r0.getAttribute('data-testid'), 'exposure-d00/A1');
    assert.strictEqual(r0.findByTestId('exposure-d00/A1-package').textContent, 'heron p-heron');
    assert.strictEqual(r0.findByTestId('exposure-d00/A1-version').textContent, '2.0.0');
    assert.strictEqual(r0.findByTestId('exposure-d00/A1-due').textContent, '7');
    assert.strictEqual(r0.findByTestId('exposure-d00/A1-state').textContent, 'exploited');

    const r1 = exposuresBody.children[1];
    assert.strictEqual(r1.getAttribute('data-testid'), 'exposure-d00/A2');
    assert.strictEqual(r1.findByTestId('exposure-d00/A2-package').textContent, 'crane p-crane');
    assert.strictEqual(r1.findByTestId('exposure-d00/A2-state').textContent, 'overdue');

    const r2 = exposuresBody.children[2];
    assert.strictEqual(r2.getAttribute('data-testid'), 'exposure-d00/A3');
    assert.strictEqual(r2.findByTestId('exposure-d00/A3-package').textContent, 'wren p-wren');
    assert.strictEqual(r2.findByTestId('exposure-d00/A3-state').textContent, 'open');

    // Change ecosystem filter to 'heron' -> shows all 20 heron exposures!
    ecoSelect.value = 'heron';
    ecoSelect.dispatch('change');
    await flushMicrotasks();
    assert.strictEqual(exposuresBody.children.length, 20);
    for (let i = 0; i < 20; i++) {
      const id = `d${String(i).padStart(2, '0')}/A1`;
      assert.strictEqual(exposuresBody.children[i].getAttribute('data-testid'), `exposure-${id}`);
      assert.strictEqual(exposuresBody.children[i].findByTestId(`exposure-${id}-package`).textContent, 'heron p-heron');
    }

    // Mutate backend state (advance day to 11 via a scan closing d00's heron exposure) and click Refresh!
    assert.strictEqual((await httpReq(port, 'POST', '/deployments/d00/scans', {
      token: 'tok-scan', idemKey: 'sc-d00-11',
      body: { day: 11, packages: [] },
    })).status, 200);

    refreshBtn.dispatch('click');
    await flushMicrotasks();
    // Keeps token AND ecosystem filter 'heron'!
    assert.strictEqual(ecoSelect.value, 'heron');
    assert.strictEqual(elDay.textContent, '11');
    assert.strictEqual(elOpen.textContent, '76');
    assert.strictEqual(exposuresBody.children.length, 19);
    assert.strictEqual(exposuresBody.children[0].getAttribute('data-testid'), 'exposure-d01/A1');

    // Switch back to bad token and click Open -> fleet MUST disappear and error MUST appear!
    tokenInput.value = 'tok-t1';
    form.dispatch('submit');
    await flushMicrotasks();
    assert.strictEqual(errorBox.isVisible(), true);
    assert.strictEqual(fleetSection.isVisible(), false);
    assert.strictEqual(exposuresBody.children.length, 0);

    console.log('ALL STAGE 2 DASHBOARD TESTS PASSED!');
  } finally {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
