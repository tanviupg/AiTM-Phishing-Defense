from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = ROOT / "module3_hardening" / "static" / "dashboard.html"


def test_dashboard_has_each_documented_screen_and_api_workflow():
    html = DASHBOARD.read_text(encoding="utf-8")

    for screen in (
        "command",
        "lab",
        "events",
        "incidents",
        "sessions",
        "rules",
        "hardening",
        "training",
    ):
        assert f'id="tab-{screen}"' in html

    for endpoint in (
        "/api/v1/dashboard/summary",
        "/api/v1/lab/scenarios",
        "/api/v1/events",
        "/api/v1/incidents",
        "/api/v1/sessions",
        "/api/v1/containment/audit",
        "/api/v1/rules",
        "/api/v1/hardening/checklist",
        "/api/v1/training/modules",
        "/api/v1/training/quiz/verify",
    ):
        assert endpoint in html

    assert "test_passed === true" in html
    assert "Enabled rules and weights control synthetic-lab detection." in html
    assert "DET-002 sets the elevated redirect-count threshold" in html
    assert "Elevated at: ' + escapeHTML(r.threshold) + ' redirects" in html
    assert "Configured window: ' + escapeHTML(r.threshold) + ' seconds" in html
    assert "The review status is manually maintained; it is not proof of application enforcement." in html
    assert "<th>Implementation scope</th>" in html
    assert "item.implementation_scope" in html
    assert "FIDO2 / WebAuthn (not integrated)" in html
    assert "DPoP / mTLS (not integrated)" in html
    assert "fb.correct_index" not in html
    assert "idx === fb.selected_index" in html
    assert "live on port 8000" not in html
    assert "@media (max-width: 600px)" in html
    assert 'main [style*="grid-template-columns"]' in html
    assert 'id="mActiveAlerts" class="metric-num">Loading...</div>' in html
    assert "Domain & TLS Anomalies" not in html
    assert "Share of ${breakdown.basis_count} incidents" in html
    assert "window.setInterval" in html
