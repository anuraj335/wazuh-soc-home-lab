#!/usr/bin/env python3
"""Capture synthetic demo views from a local Streamlit server.

Start the app with SOCLAB_PORTFOLIO_DEMO=1 on port 18501 first.
Requires Google Chrome and websocket-client.
"""
import base64
import json
import os
import socket
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

import websocket

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/images"
CHROME = shutil.which("google-chrome") or shutil.which("chromium")
if not CHROME:
    raise SystemExit("Chrome or Chromium is required.")
OUT.mkdir(parents=True, exist_ok=True)


def wait_for(fn, timeout=40):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = fn()
            if value:
                return value
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(0.5)
    raise RuntimeError("Timed out waiting for the local demo.")


def tabs():
    with urllib.request.urlopen("http://127.0.0.1:19223/json/list", timeout=2) as response:
        return json.load(response)


with socket.socket() as probe:
    probe.bind(("127.0.0.1", 19223))

with tempfile.TemporaryDirectory(prefix="soc-demo-chrome-") as profile:
    browser = subprocess.Popen(
        [CHROME, "--headless=new", *(["--no-sandbox"] if os.getenv("SOCLAB_CHROME_NO_SANDBOX") == "1" else []), "--disable-gpu",
         "--disable-background-networking", "--remote-debugging-address=127.0.0.1",
         "--remote-debugging-port=19223", "--user-data-dir=" + profile,
         "http://127.0.0.1:18501"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        tab = wait_for(lambda: next((t for t in tabs() if t.get("url", "").startswith(
            "http://127.0.0.1:18501")), None))
        ws = websocket.create_connection(tab["webSocketDebuggerUrl"], timeout=15, suppress_origin=True)
        counter = 0

        def cdp(method, params=None):
            global counter
            counter += 1
            request_id = counter
            ws.send(json.dumps({"id": request_id, "method": method, "params": params or {}}))
            while True:
                reply = json.loads(ws.recv())
                if reply.get("id") == request_id:
                    if "error" in reply:
                        raise RuntimeError(reply["error"])
                    return reply.get("result", {})

        def evaluate(expression):
            return cdp("Runtime.evaluate", {"expression": expression, "returnByValue": True})["result"].get("value")

        cdp("Emulation.setDeviceMetricsOverride",
            {"width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False})
        evidence = "--evidence" in sys.argv
        label = "Sanitized real evidence" if evidence else "Demo mode"
        wait_for(lambda: evaluate("document.body.innerText.includes('Severity distribution') && document.body.innerText.includes(" + json.dumps(label) + ")"))
        time.sleep(3)
        def capture(name):
            image = cdp("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False})["data"]
            (OUT / name).write_bytes(base64.b64decode(image))
        if evidence:
            capture("verified-fim-console.png")
        else:
            capture("console-overview.png")
        clicked = evaluate("""(() => {
            const label = [...document.querySelectorAll('label')].find(x => x.textContent.trim() === 'Investigation');
            if (!label) return false; label.click(); return true;
        })()""")
        if not clicked:
            raise RuntimeError("Investigation tab was not found.")
        wait_for(lambda: evaluate("document.body.innerText.includes('Investigation workspace')"))
        time.sleep(2)
        if not evidence:
            capture("investigation-view.png")
        ws.close()
    finally:
        browser.terminate()
        try:
            browser.wait(timeout=10)
        except subprocess.TimeoutExpired:
            browser.kill()
