"""Focused behavior checks for the inline dashboard API client."""

import shutil
import subprocess
from pathlib import Path

import pytest


NODE = shutil.which("node")
DASHBOARD = Path(__file__).parents[1] / "static" / "dashboard.html"

NODE_TEST = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const html = fs.readFileSync(process.argv[1], 'utf8');
const match = html.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(match, 'dashboard script exists');
assert.match(html, /data-required-role="admin"[^>]*onclick="resetLabData\(\)"/);
assert.match(html, /data-required-role="operator"[^>]*onclick="runSelectedScenario\(\)"/);
assert.match(html, /data-required-role="operator"[^>]*onclick="updateIncidentStatus\(\)"/);
assert.match(html, /id="mActiveAlerts" class="metric-num">Loading\.\.\.</);
assert.doesNotMatch(html, /id="m(?:ActiveAlerts|EventsProcessed|SuspiciousSessions|RevokedSessions)" class="metric-num">\d+/);
assert.doesNotMatch(html, /style="width:\s*(?:50|75|85)%/);
assert.doesNotMatch(html, /Domain & TLS Anomalies/);
assert.match(html, /window\.setInterval\([\s\S]*?30000\)/);

class Element {
  constructor() {
    this.dataset = {};
    this.style = { setProperty() {} };
    this.classList = { add() {}, remove() {} };
    this.children = [];
    this.hidden = false;
    this.disabled = false;
    this.value = 'SCN-002';
  }
  appendChild(child) { this.children.push(child); }
  setAttribute(name, value) { this[name] = value; }
  getAttribute() { return ''; }
}

const elements = new Map();
const permissionControls = [];
const queuedResponses = [];
const requestedUrls = [];
const redirects = [];
const windowListeners = new Map();
const documentListeners = new Map();
let summaryInterval;
const document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  },
  createElement() { return new Element(); },
  addEventListener(name, callback) { documentListeners.set(name, callback); },
  querySelectorAll(selector) {
    return selector === '[data-required-role]' ? permissionControls : [];
  }
};

const window = {
  location: { assign: path => redirects.push(path) },
  setInterval(callback, delay) {
    assert.equal(delay, 30000);
    summaryInterval = callback;
  },
  fetch: async input => {
    requestedUrls.push(String(input));
    if (!queuedResponses.length) throw new Error('No mocked response available');
    const item = queuedResponses.shift();
    if (item instanceof Error) throw item;
    return item;
  },
  addEventListener(name, callback) { windowListeners.set(name, callback); }
};
const sandbox = {
  window,
  document,
  Headers,
  console,
  confirm: () => true,
  alert() {}
};
Object.defineProperty(sandbox, 'fetch', {
  get() { return window.fetch; },
  set(value) { window.fetch = value; }
});
vm.createContext(sandbox);
vm.runInContext(match[1], sandbox);
vm.runInContext("csrfToken = 'test-csrf-token';", sandbox);

function response(status, body, invalidJson = false) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      if (invalidJson) throw new SyntaxError('invalid JSON');
      return body;
    },
    async text() {
      return typeof body === 'string' ? body : JSON.stringify(body);
    }
  };
}
function enqueue(item) { queuedResponses.push(item); }
function bannerText() { return document.getElementById('apiStatusBanner').textContent; }
function clearBanner() { sandbox.clearDashboardMessage(); }
function summaryResponse(eventsProcessed = 27, empty = false) {
  return response(200, {
    current_user: { role: 'operator' },
    summary_cards: {
      active_incidents: empty ? 0 : 4,
      events_processed: eventsProcessed,
      suspicious_sessions: empty ? 0 : 3,
      revoked_sessions: empty ? 0 : 2,
      contained_sessions: empty ? 0 : 2
    },
    detection_breakdown: {
      basis: 'incidents_with_stored_formula_variables',
      basis_count: empty ? 0 : 4,
      counts: empty ? { D: 0, C: 0, S: 0, E: 0, A: 0 } : { D: 2, C: 1, S: 3, E: 2, A: 0 },
      percentages: empty ? { D: 0, C: 0, S: 0, E: 0, A: 0 } : { D: 50, C: 25, S: 75, E: 50, A: 0 }
    },
    recent_incidents: []
  });
}

(async () => {
  enqueue(summaryResponse());
  await sandbox.loadSummaryMetrics();
  assert.equal(document.getElementById('mActiveAlerts').textContent, 4);

  sandbox.renderEventsTable([{
    event_id: 'EVT-PROVENANCE',
    timestamp: '2026-01-01T00:00:00Z',
    user_alias: 'synthetic-user',
    scenario: 'suspicious_simulation',
    redirect_count: 4,
    tls_anomaly: true,
    replay_indicator: true,
    severity: 'High',
    signal_provenance: {
      tls_anomaly: { status: 'simulated', label: 'Simulated' },
      replay_indicator: { status: 'simulated', label: 'Simulated' }
    }
  }, {
    event_id: 'EVT-MISSING-PROVENANCE',
    timestamp: '2026-01-01T00:00:00Z',
    user_alias: 'unknown-source',
    scenario: 'normal',
    redirect_count: 1,
    tls_anomaly: true,
    replay_indicator: true,
    severity: 'Low'
  }]);
  const eventRows = document.getElementById('eventsTableBody').children;
  const eventRow = eventRows[0].innerHTML;
  assert.match(eventRow, /Simulated · indicator present/);
  assert.doesNotMatch(eventRow, /Observed|Verified|Replayed/);
  assert.match(eventRows[1].innerHTML, /Unverified claim \(provenance missing\)/);

  sandbox.switchTab = () => {};
  enqueue(response(200, {
    incident_id: 'INC-PROVENANCE',
    title: 'Synthetic incident',
    status: 'Open',
    user_alias: 'synthetic-user',
    risk_score: 65,
    session_id: 'SES-PROVENANCE',
    session_current_status: 'active',
    timeline: [{
      timestamp: '2026-01-01T00:00:00Z',
      stage: 'Authentication Sign-in',
      details: 'Simulated TLS anomaly indicator; Simulated replay indicator supplied.'
    }],
    recommendations: []
  }));
  await sandbox.investigateIncident('INC-PROVENANCE');
  const timelineHtml = document.getElementById('incTimelineContainer').children[0].innerHTML;
  assert.match(timelineHtml, /Simulated TLS anomaly indicator/);
  assert.match(timelineHtml, /Simulated replay indicator/);
  assert.doesNotMatch(timelineHtml, /Observed|Verified/);

  assert.equal(document.getElementById('mEventsProcessed').textContent, 27);
  assert.equal(document.getElementById('mSuspiciousSessions').textContent, 3);
  assert.equal(document.getElementById('mRevokedSessions').textContent, 2);
  assert.equal(document.getElementById('statDomainSignals').textContent, '2 · 50%');
  assert.equal(document.getElementById('barDomainSignals').style.width, '50%');
  assert.equal(document.getElementById('barReplaySignals').style.width, '75%');
  assert.equal(document.getElementById('barContextSignals').style.width, '0%');
  const realLoadSummaryMetrics = sandbox.loadSummaryMetrics;
  enqueue(summaryResponse(0, true));
  await sandbox.loadSummaryMetrics();
  assert.equal(document.getElementById('mActiveAlerts').textContent, 0);
  assert.equal(document.getElementById('mEventsProcessed').textContent, 0);
  assert.equal(document.getElementById('signalBreakdownBasis').textContent, 'No incidents with recorded formula signals');
  assert.equal(document.getElementById('barDomainSignals').style.width, '0%');
  assert.match(document.getElementById('recentIncidentsBody').innerHTML, /No incidents recorded/);
  enqueue(summaryResponse());
  await sandbox.loadSummaryMetrics();

  enqueue(response(200, { ok: true }));
  assert.deepEqual(await sandbox.requestJson('/success'), { ok: true });

  enqueue(response(403, { detail: 'Operator role required' }));
  await assert.rejects(sandbox.requestJson('/forbidden'), /Operator role required/);

  enqueue(new TypeError('Failed to fetch'));
  await assert.rejects(sandbox.requestJson('/offline'), /Failed to fetch/);

  enqueue(response(200, null, true));
  await assert.rejects(sandbox.requestJson('/invalid-json'), /invalid JSON/i);

  const permissions = ['operator', 'admin'].map(requiredRole => {
    const control = new Element();
    control.dataset.requiredRole = requiredRole;
    permissionControls.push(control);
    return control;
  });
  sandbox.setCurrentRole('user');
  assert.ok(permissions.every(control => control.hidden && control.disabled));
  sandbox.setCurrentRole('operator');
  assert.equal(permissions[0].hidden, false);
  assert.equal(permissions[1].hidden, true);
  sandbox.setCurrentRole('admin');
  assert.ok(permissions.every(control => !control.hidden && !control.disabled));

  const scenario = {
    scenario_id: 'SCN-002',
    title: 'Synthetic suspicious sign-in',
    test_passed: false,
    synthetic_user: 'person@lab.invalid',
    formula_scoring: {
      score_out_of_100: 52,
      variables: { D: true, C: false, S: false, E: true, A: false },
      contributions: { D: 30, C: 0, S: 0, E: 15, A: 0 }
    },
    observed_outcome: {
      risk_level: 'MEDIUM',
      verdict: 'suspicious',
      containment_proven: false
    },
    expected_outcome: { risk_level: 'HIGH', verdict: 'suspicious' },
    defense_plan: { recommendations: [] }
  };
  enqueue(response(200, scenario));
  enqueue(summaryResponse());
  await sandbox.runSelectedScenario();
  assert.match(document.getElementById('labScenarioOutcome').textContent, /SCN-002/);
  assert.match(document.getElementById('labScenarioOutcome').textContent, /52\/100/);
  assert.match(document.getElementById('labScenarioOutcome').textContent, /Observed risk: MEDIUM/);
  assert.match(document.getElementById('labScenarioOutcome').textContent, /Detector verdict: suspicious/);
  assert.match(document.getElementById('labTestPassedBadge').innerText, /^FAIL/);
  assert.match(bannerText(), /SCN-002.*FAIL/);

  const containedScenario = {
    ...scenario,
    scenario_id: 'SCN-005',
    test_passed: true,
    expected_outcome: {
      risk_level: 'LOW',
      verdict: 'suspicious',
      protected_resource_status_code: 401,
      containment_expected: true
    },
    observed_outcome: {
      risk_level: 'LOW',
      verdict: 'suspicious',
      protected_resource_status_code: 401,
      containment_proven: true
    }
  };
  enqueue(response(200, containedScenario));
  enqueue(summaryResponse());
  await sandbox.runSelectedScenario();
  assert.match(document.getElementById('labScenarioOutcome').textContent, /Protected resource: Expected HTTP 401 \| Observed HTTP 401/);
  assert.match(document.getElementById('labScenarioOutcome').textContent, /Containment: Verified/);
  assert.match(document.getElementById('labTestPassedBadge').innerText, /^PASS/);

  let renderedScenarioCount = 0;
  sandbox.renderLabResult = () => { renderedScenarioCount += 1; };
  enqueue(response(403, { detail: 'Operator role required' }));
  await sandbox.runSelectedScenario();
  assert.equal(renderedScenarioCount, 0);
  assert.doesNotMatch(bannerText(), /PASS/);
  assert.match(bannerText(), /Operator role required/);

  let summaryRefreshes = 0;
  sandbox.loadSummaryMetrics = async () => { summaryRefreshes += 1; };
  enqueue(response(403, { detail: 'Administrator role required' }));
  await sandbox.resetLabData();
  assert.doesNotMatch(bannerText(), /reset successfully/i);
  assert.equal(summaryRefreshes, 0);
  enqueue(response(200, { status: 'success' }));
  await sandbox.resetLabData();
  assert.match(bannerText(), /reset successfully/i);
  assert.equal(summaryRefreshes, 1);

  let sessionRefreshes = 0;
  sandbox.loadSessions = async () => { sessionRefreshes += 1; };
  enqueue(response(403, { detail: 'Operator role required' }));
  await sandbox.revokeSession('SES-1');
  assert.doesNotMatch(bannerText(), /revocation verified/i);
  assert.equal(sessionRefreshes, 0);

  vm.runInContext("currentIncidentId = 'INC-1';", sandbox);
  document.getElementById('incidentStatusSelect').value = 'Resolved';
  enqueue(response(403, { detail: 'Operator role required' }));
  await sandbox.updateIncidentStatus();
  assert.doesNotMatch(bannerText(), /status updated/i);
  const investigateIncident = sandbox.investigateIncident;
  sandbox.investigateIncident = async () => {};
  enqueue(response(200, { new_status: 'Resolved' }));
  await sandbox.updateIncidentStatus();
  assert.equal(requestedUrls.at(-1), '/api/v1/incidents/INC-1/status');
  assert.match(bannerText(), /Incident status updated to Resolved/);
  sandbox.investigateIncident = investigateIncident;

  let checklistRefreshes = 0;
  sandbox.loadHardeningChecklist = async () => { checklistRefreshes += 1; };
  enqueue(response(403, { detail: 'Administrator role required' }));
  await sandbox.cycleChecklistStatus('CHK-1', 'Not assessed');
  assert.doesNotMatch(bannerText(), /Checklist item updated/i);
  assert.equal(checklistRefreshes, 0);

  enqueue(response(200, { session_id: 'SES-1' }));
  enqueue(response(403, { detail: 'Operator role required' }));
  const previousSummaryRefreshes = summaryRefreshes;
  await sandbox.containSelectedIncident();
  assert.doesNotMatch(bannerText(), /containment verified/i);
  assert.equal(summaryRefreshes, previousSummaryRefreshes);

  enqueue(response(200, {
    status_code: 401,
    access_granted: false,
    detail: 'Session revoked'
  }));
  await sandbox.testSessionAccess('SES-1');
  assert.match(bannerText(), /Protected resource returned HTTP 401/);
  assert.doesNotMatch(bannerText(), /Session is active/);

  enqueue(response(403, { detail: 'Operator role required' }));
  await sandbox.testSessionAccess('SES-1');
  assert.match(bannerText(), /Session access test failed: Operator role required/);
  assert.doesNotMatch(bannerText(), /Session is active/);

  enqueue(response(200, { status_code: 500, access_granted: false }));
  await sandbox.testSessionAccess('SES-1');
  assert.match(bannerText(), /unexpected result/);
  assert.doesNotMatch(bannerText(), /Session is active/);

  enqueue(new TypeError('Failed to fetch'));
  await sandbox.testSessionAccess('SES-1');
  assert.match(bannerText(), /Failed to fetch/);
  assert.doesNotMatch(bannerText(), /Session is active/);

  enqueue(response(200, null, true));
  await sandbox.testSessionAccess('SES-1');
  assert.match(bannerText(), /invalid JSON/i);
  assert.doesNotMatch(bannerText(), /Session is active/);

  sandbox.loadSummaryMetrics = realLoadSummaryMetrics;
  vm.runInContext("csrfToken = 'test-csrf-token';", sandbox);
  enqueue(summaryResponse());
  await windowListeners.get('DOMContentLoaded')();
  assert.equal(typeof summaryInterval, 'function');
  enqueue(summaryResponse(28));
  await summaryInterval();
  assert.equal(document.getElementById('mEventsProcessed').textContent, 28);
  enqueue(summaryResponse(29));
  await documentListeners.get('visibilitychange')();
  assert.equal(document.getElementById('mEventsProcessed').textContent, 29);

  enqueue(response(503, { detail: 'Dashboard temporarily unavailable' }));
  await sandbox.loadSummaryMetrics();
  assert.equal(document.getElementById('mActiveAlerts').textContent, 'Unavailable');
  assert.match(bannerText(), /temporarily unavailable/i);
  assert.deepEqual(redirects, []);

  enqueue(response(401, { detail: 'Authentication required' }));
  await sandbox.loadSummaryMetrics();
  assert.equal(document.getElementById('mActiveAlerts').textContent, 'Unavailable');
  assert.match(bannerText(), /session expired/i);
  assert.deepEqual(redirects, ['/login']);
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
"""


@pytest.mark.skipif(NODE is None, reason="Node.js is required to exercise the dashboard JavaScript")
def test_dashboard_api_errors_and_role_aware_results():
    result = subprocess.run(
        [NODE, "-e", NODE_TEST, str(DASHBOARD)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
