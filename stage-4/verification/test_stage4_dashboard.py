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
    data_dir = tempfile.mkdtemp(prefix="exp-dash4-")
    stage4_dir = Path(__file__).resolve().parent.parent
    entry = stage4_dir / "src" / "server.js"
    if not entry.exists():
        raise RuntimeError(f"Stage 4 entrypoint not found: {entry}")
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["DATA_DIR"] = data_dir
    proc = subprocess.Popen(
        ["node", str(entry)],
        cwd=str(stage4_dir),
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
    raise RuntimeError("Stage 4 server did not become healthy within 15s")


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


def run_test():
    external_url = os.environ.get("EXPOSURE_URL", "").rstrip("/")
    proc = None
    data_dir = None
    if external_url:
        base_url = external_url
    else:
        base_url, proc, data_dir = start_local_server()

    try:
        tokens = {
            "feed": "dash4-feed",
            "scanner": "dash4-scan",
            "ops": "dash4-ops",
            "t1": "dash4-t1",
        }
        status, raw, _ = http_req(
            base_url,
            "POST",
            "/_test/reset",
            body={
                "teams": [{"team_id": "t1", "token": tokens["t1"]}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                ],
                "feed_token": tokens["feed"],
                "scanner_token": tokens["scanner"],
                "ops_token": tokens["ops"],
            },
        )
        assert status == 204, f"reset failed: {status} {raw}"

        # Seed releases and advisories
        for eco, pkg, ver in [
            ("wren", "liba", "1.0.0"),
            ("wren", "liba", "2.0.0"),
            ("heron", "libb", "1.0"),
            ("heron", "libb", "2.0"),
        ]:
            st, r, _ = http_req(
                base_url, "POST", "/releases",
                token=tokens["feed"], idem_key=f"r-{eco}-{pkg}-{ver}",
                body={"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
            )
            assert st == 201, r

        # A1: severity 70 (+30 -> fix_by 30), later amended to 95 (+7 -> fix_by 7) -> overdue on day 15, then accepted!
        http_req(
            base_url, "POST", "/advisories",
            token=tokens["feed"], idem_key="a1",
            body={
                "advisory_id": "A1", "ecosystem": "wren", "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 70, "likelihood": 500, "day": 0,
            },
        )
        # A2: severity 95 (+7 -> fix_by 7), exploited since day 10 -> overdue + exploited on day 15
        http_req(
            base_url, "POST", "/advisories",
            token=tokens["feed"], idem_key="a2",
            body={
                "advisory_id": "A2", "ecosystem": "heron", "package": "libb",
                "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                "severity": 95, "likelihood": 500, "day": 0,
            },
        )
        http_req(
            base_url, "POST", "/deployments/d1/scans",
            token=tokens["scanner"], idem_key="sc1",
            body={"day": 0, "packages": [{"ecosystem": "wren", "package": "liba", "version": "1.0.0"}]},
        )
        http_req(
            base_url, "POST", "/deployments/d2/scans",
            token=tokens["scanner"], idem_key="sc2",
            body={"day": 0, "packages": [{"ecosystem": "heron", "package": "libb", "version": "1.0"}]},
        )
        # Amend A1 severity on day 15 -> 95 (fix_by becomes 0 + 7 = 7)
        http_req(
            base_url, "POST", "/advisories/A1/amendments",
            token=tokens["feed"], idem_key="am1",
            body={"day": 15, "severity": 95},
        )
        # Accept d1/A1 until day 20 -> not overdue, weight 0!
        http_req(
            base_url, "POST", "/acceptances",
            token=tokens["ops"], idem_key="acc1",
            body={"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 15},
        )
        # Late exploit A2 with since=10 on day 15
        http_req(
            base_url, "POST", "/advisories/A2/exploited",
            token=tokens["feed"], idem_key="ex2",
            body={"day": 15, "since": 10},
        )

        # Fetch raw HTML to verify no external references
        st, html, _ = http_req(base_url, "GET", "/dashboard")
        assert st == 200, f"GET /dashboard returned {st}"
        check_no_external_hosts(html)

        with sync_playwright() as p:
            browser = launch_browser(p)
            context = browser.new_context()
            page = context.new_page()

            external_requests = []
            def on_req(req):
                if not req.url.startswith(base_url) and not req.url.startswith("data:") and not req.url.startswith("blob:"):
                    external_requests.append(req.url)
            page.on("request", on_req)

            page.goto(f"{base_url}/dashboard", wait_until="networkidle")

            # Before open succeeds: no summary-* or exposure-* visible
            for tid in ["summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"]:
                loc = page.locator(f'[data-testid="{tid}"]')
                assert loc.count() == 0 or not loc.first.is_visible(), f"{tid} visible before open"
            assert page.locator('[data-testid^="exposure-"]').count() == 0 or not page.locator('[data-testid^="exposure-"]').first.is_visible()

            # Try team token -> dashboard-error visible, fleet hidden
            page.get_by_test_id("dashboard-token").fill(tokens["t1"])
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("dashboard-error").wait_for(state="visible", timeout=5000)
            assert page.get_by_test_id("dashboard-error").inner_text().strip() != ""
            for tid in ["summary-day", "summary-open-exposures", "summary-risk"]:
                loc = page.locator(f'[data-testid="{tid}"]')
                assert loc.count() == 0 or not loc.first.is_visible()

            # Now open with ops token
            page.get_by_test_id("dashboard-token").fill(tokens["ops"])
            page.get_by_test_id("dashboard-open").click()
            page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)

            err_loc = page.get_by_test_id("dashboard-error")
            assert err_loc.count() == 0 or not err_loc.first.is_visible(), "dashboard-error still visible on valid ops token"

            # Summary checks:
            # d1/A1: accepted -> overdue=false, exploited=false, weight=0
            # d2/A2: unaccepted, exploited, overdue -> weight = 2 * 95 * 10 * 5 = 9500
            assert page.get_by_test_id("summary-day").inner_text().strip() == "15"
            assert page.get_by_test_id("summary-open-exposures").inner_text().strip() == "2"
            assert page.get_by_test_id("summary-overdue").inner_text().strip() == "1"
            assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == "1"
            assert page.get_by_test_id("summary-risk").inner_text().strip() == "9500"

            # Row checks
            assert page.get_by_test_id("exposure-d1/A1-package").inner_text().strip() == "wren liba"
            assert page.get_by_test_id("exposure-d1/A1-version").inner_text().strip() == "1.0.0"
            assert page.get_by_test_id("exposure-d1/A1-due").inner_text().strip() == "7"
            assert page.get_by_test_id("exposure-d1/A1-state").inner_text().strip() == "open"

            assert page.get_by_test_id("exposure-d2/A2-package").inner_text().strip() == "heron libb"
            assert page.get_by_test_id("exposure-d2/A2-state").inner_text().strip() == "exploited"

            # Ecosystem filter
            sel = page.get_by_test_id("exposures-ecosystem")
            opts = [o.get_attribute("value") for o in sel.locator("option").all()]
            assert opts == ["", "plain", "wren", "heron", "crane"] or set(opts) == {"", "plain", "wren", "heron", "crane"}
            sel.select_option("wren")
            page.wait_for_timeout(200)
            assert page.get_by_test_id("exposure-d1/A1").is_visible()
            assert page.locator('[data-testid="exposure-d2/A2"]').count() == 0

            # Withdraw A1 on day 16 -> refresh keeps token & ecosystem filter ("wren") and shows 0 rows
            http_req(
                base_url, "POST", "/advisories/A1/withdrawal",
                token=tokens["feed"], idem_key="wd1",
                body={"day": 16},
            )
            page.get_by_test_id("dashboard-refresh").click()
            page.wait_for_timeout(250)
            assert page.get_by_test_id("summary-day").inner_text().strip() == "16"
            assert page.get_by_test_id("summary-open-exposures").inner_text().strip() == "1"
            assert page.locator('[data-testid="exposure-d1/A1"]').count() == 0
            assert page.get_by_test_id("exposures-ecosystem").input_value() == "wren"

            assert not external_requests, f"Dashboard made external requests: {external_requests}"
            browser.close()

        print("test_stage4_dashboard: PASS")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if data_dir is not None:
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    run_test()
