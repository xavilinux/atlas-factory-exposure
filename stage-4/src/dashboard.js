'use strict';

// Self-contained Operations Dashboard HTML served at GET /dashboard (no external requests)

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure — Operations Dashboard</title>
<link rel="icon" href="data:,">
<style>
  :root {
    --bg: #0f172a;
    --panel: #1e293b;
    --panel-alt: #162032;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-hover: #0ea5e9;
    --danger-bg: #450a0a;
    --danger-border: #dc2626;
    --danger-text: #fecaca;
    --warn-bg: #451a03;
    --warn-text: #fde68a;
    --ok-bg: #052e16;
    --ok-text: #bbf7d0;
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body {
    margin: 0;
    padding: 24px;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .container {
    max-width: 1180px;
    margin: 0 auto;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    margin-bottom: 20px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  h1 {
    margin: 0;
    font-size: 1.4rem;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    background: var(--panel);
    padding: 14px 16px;
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 18px;
  }
  .controls label {
    font-size: 0.85rem;
    color: var(--muted);
    font-weight: 600;
  }
  input[type="text"], select {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 10px;
    font-size: 0.9rem;
  }
  input[type="text"] {
    min-width: 240px;
    flex: 1 1 240px;
  }
  button {
    background: var(--accent);
    color: #082f49;
    border: none;
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 0.9rem;
    font-weight: 600;
    cursor: pointer;
  }
  button:hover { background: var(--accent-hover); }
  button.secondary {
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
  }
  button.secondary:hover { background: #26354d; }
  .error-banner {
    background: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger-text);
    padding: 12px 16px;
    border-radius: 8px;
    margin-bottom: 18px;
    font-weight: 500;
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .card-label {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    margin-bottom: 6px;
  }
  .card-value {
    font-size: 1.55rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .table-wrap {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th, td {
    text-align: left;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
  }
  th {
    background: var(--panel-alt);
    color: var(--muted);
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: rgba(56, 189, 248, 0.05); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
  }
  .badge-exploited { background: var(--danger-bg); color: var(--danger-text); border: 1px solid var(--danger-border); }
  .badge-overdue { background: var(--warn-bg); color: var(--warn-text); border: 1px solid #d97706; }
  .badge-open { background: var(--ok-bg); color: var(--ok-text); border: 1px solid #16a34a; }
  .empty-note {
    padding: 18px 14px;
    color: var(--muted);
    font-size: 0.9rem;
    text-align: center;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Exposure Operations Dashboard</h1>
  </header>

  <form id="auth-form" class="controls" novalidate>
    <label for="token-input">Ops Token</label>
    <input id="token-input" type="text" data-testid="dashboard-token" autocomplete="off" placeholder="Enter ops bearer token">
    <button type="submit" data-testid="dashboard-open">Open</button>
    <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    <label for="eco-select">Ecosystem</label>
    <select id="eco-select" data-testid="exposures-ecosystem">
      <option value="">All ecosystems</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </form>

  <div id="error-box" class="error-banner" data-testid="dashboard-error" role="alert" hidden></div>

  <section id="fleet-section" hidden>
    <div class="summary-grid">
      <div class="card">
        <div class="card-label">Day</div>
        <div class="card-value" data-testid="summary-day"></div>
      </div>
      <div class="card">
        <div class="card-label">Open Exposures</div>
        <div class="card-value" data-testid="summary-open-exposures"></div>
      </div>
      <div class="card">
        <div class="card-label">Overdue</div>
        <div class="card-value" data-testid="summary-overdue"></div>
      </div>
      <div class="card">
        <div class="card-label">Exploited Open</div>
        <div class="card-value" data-testid="summary-exploited-open"></div>
      </div>
      <div class="card">
        <div class="card-label">Risk</div>
        <div class="card-value" data-testid="summary-risk"></div>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Deployment</th>
            <th>Advisory</th>
            <th>Package</th>
            <th>Version</th>
            <th>Fix By</th>
            <th>State</th>
          </tr>
        </thead>
        <tbody data-testid="exposures"></tbody>
      </table>
      <div id="empty-note" class="empty-note" hidden>No matching open exposures.</div>
    </div>
  </section>
</div>

<script>
(function () {
  'use strict';

  var form = document.getElementById('auth-form');
  var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
  var openBtn = document.querySelector('[data-testid="dashboard-open"]');
  var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
  var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
  var errorBox = document.querySelector('[data-testid="dashboard-error"]');
  var fleetSection = document.getElementById('fleet-section');
  var exposuresBody = document.querySelector('[data-testid="exposures"]');
  var emptyNote = document.getElementById('empty-note');

  var elDay = document.querySelector('[data-testid="summary-day"]');
  var elOpen = document.querySelector('[data-testid="summary-open-exposures"]');
  var elOverdue = document.querySelector('[data-testid="summary-overdue"]');
  var elExploited = document.querySelector('[data-testid="summary-exploited-open"]');
  var elRisk = document.querySelector('[data-testid="summary-risk"]');

  var activeToken = '';
  var isLoaded = false;
  var requestSeq = 0;

  function parseJsonPreserveInts(text) {
    var safe = text.replace(/("(?:day|risk|fix_by|opened_day|accepted_until|open_exposures|overdue|exploited_open)"\\s*:\\s*)(-?\\d+)/g, '$1"$2"');
    return JSON.parse(safe);
  }

  function clearFleet() {
    fleetSection.hidden = true;
    exposuresBody.replaceChildren();
    emptyNote.hidden = true;
    elDay.textContent = '';
    elOpen.textContent = '';
    elOverdue.textContent = '';
    elExploited.textContent = '';
    elRisk.textContent = '';
  }

  function showError(message) {
    isLoaded = false;
    clearFleet();
    errorBox.textContent = message || 'Authentication failed: valid ops token required.';
    errorBox.hidden = false;
  }

  function hideError() {
    errorBox.hidden = true;
    errorBox.textContent = '';
  }

  function renderFleet(summary, exposures) {
    hideError();
    elDay.textContent = String(summary.day);
    elOpen.textContent = String(summary.open_exposures);
    elOverdue.textContent = String(summary.overdue);
    elExploited.textContent = String(summary.exploited_open);
    elRisk.textContent = String(summary.risk);

    var frag = document.createDocumentFragment();
    var limit = exposures.length < 50 ? exposures.length : 50;
    for (var i = 0; i < limit; i++) {
      var exp = exposures[i];
      var key = exp.deployment_id + '/' + exp.advisory_id;
      var tr = document.createElement('tr');
      tr.setAttribute('data-testid', 'exposure-' + key);

      var tdDep = document.createElement('td');
      tdDep.className = 'mono';
      tdDep.textContent = exp.deployment_id;

      var tdAdv = document.createElement('td');
      tdAdv.className = 'mono';
      tdAdv.textContent = exp.advisory_id;

      var tdPkg = document.createElement('td');
      tdPkg.className = 'mono';
      tdPkg.setAttribute('data-testid', 'exposure-' + key + '-package');
      tdPkg.textContent = exp.ecosystem + ' ' + exp.package;

      var tdVer = document.createElement('td');
      tdVer.className = 'mono';
      tdVer.setAttribute('data-testid', 'exposure-' + key + '-version');
      tdVer.textContent = exp.version;

      var tdDue = document.createElement('td');
      tdDue.className = 'mono';
      tdDue.setAttribute('data-testid', 'exposure-' + key + '-due');
      tdDue.textContent = String(exp.fix_by);

      var stateText = exp.exploited ? 'exploited' : (exp.overdue ? 'overdue' : 'open');
      var tdState = document.createElement('td');
      var badge = document.createElement('span');
      badge.className = 'badge badge-' + stateText;
      badge.setAttribute('data-testid', 'exposure-' + key + '-state');
      badge.textContent = stateText;
      tdState.appendChild(badge);

      tr.appendChild(tdDep);
      tr.appendChild(tdAdv);
      tr.appendChild(tdPkg);
      tr.appendChild(tdVer);
      tr.appendChild(tdDue);
      tr.appendChild(tdState);
      frag.appendChild(tr);
    }

    exposuresBody.replaceChildren(frag);
    emptyNote.hidden = limit > 0;
    fleetSection.hidden = false;
    isLoaded = true;
  }

  async function loadFleet(token) {
    var seq = ++requestSeq;
    if (!token) {
      showError('An ops token is required.');
      return;
    }

    var eco = ecoSelect.value;
    var expUrl = '/exposures?limit=50' + (eco ? ('&ecosystem=' + encodeURIComponent(eco)) : '');
    var headers = { 'Authorization': 'Bearer ' + token };

    try {
      var results = await Promise.all([
        fetch('/summary', { method: 'GET', headers: headers, cache: 'no-store' }),
        fetch(expUrl, { method: 'GET', headers: headers, cache: 'no-store' })
      ]);

      if (seq !== requestSeq) return;

      var sumRes = results[0];
      var expRes = results[1];

      if (!sumRes.ok) {
        var errMsg = 'Invalid or unauthorized token (HTTP ' + sumRes.status + ').';
        try {
          var errObj = JSON.parse(await sumRes.text());
          if (errObj && errObj.error && errObj.error.message) {
            errMsg = errObj.error.message;
          }
        } catch (_) {}
        showError(errMsg);
        return;
      }

      if (!expRes.ok) {
        var expErrMsg = 'Failed to load exposures (HTTP ' + expRes.status + ').';
        try {
          var expErrObj = JSON.parse(await expRes.text());
          if (expErrObj && expErrObj.error && expErrObj.error.message) {
            expErrMsg = expErrObj.error.message;
          }
        } catch (_) {}
        showError(expErrMsg);
        return;
      }

      var texts = await Promise.all([sumRes.text(), expRes.text()]);
      if (seq !== requestSeq) return;

      var summaryData = parseJsonPreserveInts(texts[0]);
      var exposuresData = parseJsonPreserveInts(texts[1]);
      renderFleet(summaryData, exposuresData.exposures || []);
    } catch (_) {
      if (seq !== requestSeq) return;
      showError('Failed to reach Exposure service.');
    }
  }

  form.addEventListener('submit', function (ev) {
    ev.preventDefault();
    activeToken = tokenInput.value;
    loadFleet(activeToken);
  });

  refreshBtn.addEventListener('click', function () {
    var tok = isLoaded ? activeToken : tokenInput.value;
    activeToken = tok;
    loadFleet(tok);
  });

  ecoSelect.addEventListener('change', function () {
    if (isLoaded) {
      loadFleet(activeToken);
    }
  });
})();
</script>
</body>
</html>
`;

module.exports = {
  DASHBOARD_HTML,
};
