import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(base_url: str, method: str, path: str, *, token=None, idem_key=None, body=None):
    url = base_url.rstrip("/") + path
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, raw, (json.loads(raw) if raw.startswith("{") else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        return e.code, raw, (json.loads(raw) if raw.startswith("{") else None)


def start_local_server():
    port = get_free_port()
    data_dir = tempfile.mkdtemp(prefix="exp-dash-")
    stage2_dir = Path(__file__).resolve().parent.parent
    entry = stage2_dir / "src" / "server.js"
    if not entry.exists():
        raise RuntimeError(f"Stage 2 entrypoint not found: {entry}")
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["DATA_DIR"] = data_dir
    proc = subprocess.Popen(
        ["node", str(entry)],
        cwd=str(stage2_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15
    while time.time() < deadline:
        try:
            status, _, _ = http_req(base_url, "GET", "/health")
            if status == 200:
                return base_url, proc, data_dir
        except Exception:
            pass
        time.sleep(0.08)
    proc.kill()
    shutil.rmtree(data_dir, ignore_errors=True)
    raise RuntimeError("Stage 2 server did not become healthy within 15s")


def launch_browser(p):
    for kwargs in [
        {"headless": True},
        {"headless": True, "channel": "msedge"},
        {"headless": True, "channel": "chrome"},
    ]:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No headless Chromium/Edge/Chrome browser available for Playwright")


def check_no_external_hosts(html: str):
    # Disallow any external http(s):// URLs or protocol-relative //host in attributes/fetch/import
    http_urls = re.findall(r"""https?://[^\s"'`<>()]+""", html)
    proto_rel = re.findall(r"""(?:src|href|action|url|fetch)\s*[=(]\s*["'`]?//([A-Za-z0-9.-]+)""", html)
    external = [
        u for u in http_urls
        if not u.startswith("http://127.0.0.1")
        and not u.startswith("http://localhost")
        and not u.startswith("http://www.w3.org/")
        and not u.startswith("https://www.w3.org/")
    ] + [f"//{h}" for h in proto_rel if h not in ("127.0.0.1", "localhost")]
    assert not external, f"Dashboard references external hosts: {external}"


def assert_no_fleet_visible(page):
    for tid in [
        "summary-day",
        "summary-open-exposures",
        "summary-overdue",
        "summary-exploited-open",
        "summary-risk",
    ]:
        loc = page.locator(f'[data-testid="{tid}"]')
        assert loc.count() == 0 or not loc.first.is_visible(), f"{tid} must not be visible"
    exp_rows = page.locator('[data-testid^="exposure-"]')
    for i in range(exp_rows.count()):
        assert not exp_rows.nth(i).is_visible(), "No exposure-* element may be visible"


def expected_state(exp: dict) -> str:
    if exp["exploited"]:
        return "exploited"
    if exp["overdue"]:
        return "overdue"
    return "open"


def verify_exposures_dom(page, base_url: str, ops_token: str, ecosystem: str):
    q = f"/exposures?limit=100" + (f"&ecosystem={ecosystem}" if ecosystem else "")
    st, raw, data = http_req(base_url, "GET", q, token=ops_token)
    assert st == 200, f"GET {q} failed: {st} {raw}"
    expected = data["exposures"][:50]

    container = page.locator('[data-testid="exposures"]')
    assert container.is_visible(), "exposures container must be visible"
    children = container.locator(":scope > *")
    assert children.count() == len(expected), (
        f"Expected {len(expected)} exposure rows for ecosystem={ecosystem!r}, got {children.count()}"
    )
    for idx, exp in enumerate(expected):
        row = children.nth(idx)
        key = f"{exp['deployment_id']}/{exp['advisory_id']}"
        assert row.get_attribute("data-testid") == f"exposure-{key}", (
            f"Row {idx} data-testid mismatch: {row.get_attribute('data-testid')} != exposure-{key}"
        )
        pkg_text = page.locator(f'[data-testid="exposure-{key}-package"]').inner_text().strip()
        ver_text = page.locator(f'[data-testid="exposure-{key}-version"]').inner_text().strip()
        due_text = page.locator(f'[data-testid="exposure-{key}-due"]').inner_text().strip()
        state_text = page.locator(f'[data-testid="exposure-{key}-state"]').inner_text().strip()
        assert pkg_text == f"{exp['ecosystem']} {exp['package']}", f"pkg mismatch: {pkg_text!r}"
        assert ver_text == exp["version"], f"version mismatch: {ver_text!r} != {exp['version']!r}"
        assert due_text == str(exp["fix_by"]), f"due mismatch: {due_text!r} != {exp['fix_by']}"
        assert state_text == expected_state(exp), f"state mismatch: {state_text!r} != {expected_state(exp)!r}"


def run_tests(base_url: str):
    # 1. Check GET /dashboard without token & no external host loads
    st, html, _ = http_req(base_url, "GET", "/dashboard")
    assert st == 200, f"GET /dashboard returned {st}"
    check_no_external_hosts(html)

    # 2. Seed fleet with 56 exposures across all 4 ecosystems (exploited, overdue, open)
    tok = {
        "feed": "dash-feed",
        "scanner": "dash-scan",
        "ops": "dash-ops",
        "t1": "dash-t1",
    }
    deployments = [
        {"deployment_id": f"d.{i:02d}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [0, 3]}
        for i in range(1, 15)
    ]  # 14 deployments * 4 ecosystems = 56 exposures!
    st, raw, _ = http_req(base_url, "POST", "/_test/reset", body={
        "teams": [{"team_id": "t1", "token": tok["t1"]}],
        "deployments": deployments,
        "feed_token": tok["feed"],
        "scanner_token": tok["scanner"],
        "ops_token": tok["ops"],
    })
    assert st == 204, f"reset failed: {st} {raw}"

    ecos = [
        ("plain", "pkg-p", "1.0.0", "2.0.0", 95),   # fix_by = +7 -> overdue after day 8!
        ("wren", "pkg-w", "1.0.0-alpha", "1.0.0", 75),  # fix_by = +30 -> open on day 10
        ("heron", "pkg-h", "1.0", "2.0", 95),       # exploited -> exploited!
        ("crane", "pkg-c", "1.0~rc1", "1.0", 50),   # open
    ]
    k = 0
    for eco, pkg, v_old, v_fix, sev in ecos:
        for v in (v_old, v_fix):
            k += 1
            st, raw, _ = http_req(base_url, "POST", "/releases", token=tok["feed"], idem_key=f"d-rel-{k}", body={
                "ecosystem": eco, "package": pkg, "version": v, "day": 1
            })
            assert st == 201, raw
        k += 1
        st, raw, _ = http_req(base_url, "POST", "/advisories", token=tok["feed"], idem_key=f"d-adv-{k}", body={
            "advisory_id": f"ADV:{eco}",
            "ecosystem": eco,
            "package": pkg,
            "ranges": [{"introduced": v_old, "fixed": v_fix}],
            "severity": sev,
            "likelihood": 300,
            "day": 1,
        })
        assert st == 201, raw

    # Flag heron advisory exploited on day 2
    k += 1
    st, raw, _ = http_req(base_url, "POST", "/advisories/ADV:heron/exploited", token=tok["feed"], idem_key=f"d-exp-{k}", body={"day": 2})
    assert st == 200, raw

    # Scan all 14 deployments on day 1? Day is now 2, so scan on day 2!
    scan_pkgs = [{"ecosystem": eco, "package": pkg, "version": v_old} for eco, pkg, v_old, _, _ in ecos]
    for d in deployments:
        k += 1
        st, raw, _ = http_req(
            base_url, "POST", f"/deployments/{d['deployment_id']}/scans",
            token=tok["scanner"], idem_key=f"d-sc-{k}",
            body={"day": 2, "packages": scan_pkgs}
        )
        assert st == 200, raw

    # Advance day to 12 via a release so plain (opened day 2, sev 95 -> fix_by=9) becomes overdue!
    k += 1
    st, raw, _ = http_req(base_url, "POST", "/releases", token=tok["feed"], idem_key=f"d-day12", body={
        "ecosystem": "plain", "package": "pkg-p", "version": "3.0.0", "day": 12
    })
    assert st == 201, raw

    with sync_playwright() as p:
        browser = launch_browser(p)
        try:
            page = browser.new_page()
            page.goto(f"{base_url}/dashboard", wait_until="networkidle")

            # Initial state: no summary-* or exposure-* visible, dashboard-error hidden/absent
            assert_no_fleet_visible(page)
            err_loc = page.locator('[data-testid="dashboard-error"]')
            assert err_loc.count() == 0 or not err_loc.first.is_visible(), "dashboard-error must be hidden initially"

            # Invalid token -> error visible, no fleet visible
            page.locator('[data-testid="dashboard-token"]').fill("wrong-token")
            page.locator('[data-testid="dashboard-open"]').click()
            err_loc.first.wait_for(state="visible", timeout=5000)
            assert len(err_loc.first.inner_text().strip()) > 0
            assert_no_fleet_visible(page)

            # Team (non-ops) token -> error visible, no fleet visible
            page.locator('[data-testid="dashboard-token"]').fill(tok["t1"])
            page.locator('[data-testid="dashboard-open"]').click()
            err_loc.first.wait_for(state="visible", timeout=5000)
            assert len(err_loc.first.inner_text().strip()) > 0
            assert_no_fleet_visible(page)

            # Valid ops token -> fleet visible, error hidden
            page.locator('[data-testid="dashboard-token"]').fill(tok["ops"])
            page.locator('[data-testid="dashboard-open"]').click()
            page.locator('[data-testid="summary-day"]').wait_for(state="visible", timeout=5000)
            assert err_loc.count() == 0 or not err_loc.first.is_visible(), "dashboard-error must hide on valid ops token"

            # Check summary numbers match GET /summary
            _, _, sum_json = http_req(base_url, "GET", "/summary", token=tok["ops"])
            for field, tid in [
                ("day", "summary-day"),
                ("open_exposures", "summary-open-exposures"),
                ("overdue", "summary-overdue"),
                ("exploited_open", "summary-exploited-open"),
                ("risk", "summary-risk"),
            ]:
                val = page.locator(f'[data-testid="{tid}"]').inner_text().strip()
                assert val == str(sum_json[field]), f"{tid} expected {sum_json[field]}, got {val!r}"

            # Check select options
            sel = page.locator('[data-testid="exposures-ecosystem"]')
            opts = sel.locator("option").evaluate_all("els => els.map(e => e.value)")
            assert opts == ["", "plain", "wren", "heron", "crane"], f"select options mismatch: {opts}"

            # Check 50-row cap for all ecosystems
            verify_exposures_dom(page, base_url, tok["ops"], "")

            # Filter per ecosystem
            for eco in ["heron", "wren", "crane", "plain", ""]:
                sel.select_option(eco)
                page.wait_for_timeout(200)
                verify_exposures_dom(page, base_url, tok["ops"], eco)

            # Select heron, mutate backend (flag crane exploited + close d.01 heron via scan), click refresh
            sel.select_option("heron")
            page.wait_for_timeout(200)
            k += 1
            st, raw, _ = http_req(
                base_url, "POST", "/deployments/d.01/scans",
                token=tok["scanner"], idem_key=f"d-close-d01",
                body={"day": 13, "packages": [{"ecosystem": "heron", "package": "pkg-h", "version": "2.0"}]}
            )
            assert st == 200, raw

            page.locator('[data-testid="dashboard-refresh"]').click()
            page.wait_for_timeout(400)
            assert sel.input_value() == "heron", "dashboard-refresh must preserve selected ecosystem filter"
            assert page.locator('[data-testid="summary-day"]').inner_text().strip() == "13"
            verify_exposures_dom(page, base_url, tok["ops"], "heron")

            # Now enter bad token and click dashboard-open -> error visible AND fleet hidden!
            page.locator('[data-testid="dashboard-token"]').fill("invalid-after-open")
            page.locator('[data-testid="dashboard-open"]').click()
            err_loc.first.wait_for(state="visible", timeout=5000)
            assert_no_fleet_visible(page)

            print("ALL test_dashboard CHECKS PASSED!")
        finally:
            browser.close()


def main():
    ext_url = os.environ.get("EXPOSURE_URL", "").strip().rstrip("/")
    if ext_url:
        run_tests(ext_url)
    else:
        base_url, proc, data_dir = start_local_server()
        try:
            run_tests(base_url)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
