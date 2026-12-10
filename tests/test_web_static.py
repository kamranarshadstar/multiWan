"""The Web UI's files: one script bundle, no inline script, nothing outside static/ served."""

import os
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from multiwan import web_ui
from multiwan.db import Database

JS_DIR = os.path.join(web_ui.STATIC_DIR, "js")


def listed():
    with open(os.path.join(JS_DIR, "bundle.txt")) as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]


def test_every_script_is_in_the_bundle_once():
    files = sorted(f for f in os.listdir(JS_DIR) if f.endswith(".js"))
    assert sorted(listed()) == files  # a new file must be added to bundle.txt
    assert len(set(listed())) == len(listed())
    assert listed()[0] == "core.js" and listed()[-1] == "main.js"  # helpers first, start-up last


def test_page_has_no_inline_script():
    html = open(os.path.join(web_ui.STATIC_DIR, "index.html")).read()
    assert re.findall(r"<script[^>]*>", html) == ['<script src="/static/app.js" defer>']
    assert "</script>" in html and not re.search(r"<script[^>]*>[^<]+</script>", html)
    assert not re.search(r"\son[a-z]+=", html)  # no onclick=... (the policy would block it)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_bundle_is_valid_javascript(tmp_path):
    p = tmp_path / "app.js"
    p.write_bytes(web_ui.js_bundle())
    assert subprocess.run(["node", "--check", str(p)], capture_output=True).returncode == 0


def test_static_files_and_policy(tmp_path):
    db = Database(str(tmp_path / "multiwan.db"))
    db.init_schema()
    srv = web_ui.make_server(db, "127.0.0.1", 0, lan_iface="lo")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        r = urllib.request.urlopen(base + "/static/app.js")
        body = r.read().decode()
        assert r.headers["Content-Type"].startswith("text/javascript")
        assert all(f"/* ---- {n} ---- */" in body for n in listed())
        assert urllib.request.urlopen(base + "/static/app.css").headers["Content-Type"].startswith("text/css")
        csp = urllib.request.urlopen(base + "/").headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp and "unsafe-inline'; style" not in csp.split("script-src")[1][:30]
        for bad in ("/static/../web_ui.py", "/static/js/../../db.py", "/static/js/bundle.txt", "/static/index.py",
                    "/static/%2e%2e/web_ui.py"):
            with pytest.raises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(base + bad)
            assert e.value.code == 404
    finally:
        srv.hub.stop()
        srv.shutdown()
