#!/usr/bin/env python3
"""CrossGuard v0.2 Full Project Interactive Console & Lab Runner.
Uses Python 3 stdlib only (no pip install required).
Run: python ui/server.py
"""
import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import time
import urllib.parse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI_DIR = os.path.dirname(os.path.abspath(__file__))
CROSSGUARD_DIR = os.path.join(ROOT_DIR, "crossguard")
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
CONF_PATH = os.path.join(CROSSGUARD_DIR, "etc", "crossguard.conf")
PORT = 8765


def parse_conf():
    defaults = {
        "INTERVAL": 5,
        "CHECK_EVERY": 6,
        "FAIL_WEIGHT": 1,
        "SCAN_WEIGHT": 5,
        "BAN_SCORE": 5,
        "HALF_LIFE": 60,
        "BAN_TIME": 600,
        "MIN_PROC_AGE": 30,
        "PERSIST_CYCLES": 2,
        "WHITELIST": "127.0.0.1 192.168.56.1",
        "WIN_TOKEN": "change-me",
        "DRY_RUN": 0,
    }
    if not os.path.isfile(CONF_PATH):
        return defaults
    with open(CONF_PATH, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k in defaults:
                if isinstance(defaults[k], int):
                    try:
                        defaults[k] = int(v)
                    except ValueError:
                        pass
                else:
                    defaults[k] = v
    return defaults


def get_evidence_summary():
    folders = [
        "00_environment",
        "01_setup",
        "02_functional",
        "03_tamper",
        "04_benchmark",
        "05_charts",
        "06_screenshots",
        "errors",
    ]
    result = {}
    for folder in folders:
        p = os.path.join(EVIDENCE_DIR, folder)
        if os.path.isdir(p):
            result[folder] = sorted(
                f for f in os.listdir(p) if os.path.isfile(os.path.join(p, f))
            )
        else:
            result[folder] = []
    return result


def list_project_files():
    files = []
    for root, _, filenames in os.walk(CROSSGUARD_DIR):
        for fn in sorted(filenames):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, ROOT_DIR).replace("\\", "/")
            files.append(rel)
    if os.path.isfile(os.path.join(ROOT_DIR, "TESTING_GUIDE.md")):
        files.append("TESTING_GUIDE.md")
    return sorted(files)


def run_offline_tests():
    t0 = time.time()
    wsl_path = "/mnt/" + CROSSGUARD_DIR[0].lower() + CROSSGUARD_DIR[2:].replace("\\", "/")
    cmd = ["wsl", "bash", "-c", f"cd '{wsl_path}' && bash tests/run_tests.sh"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace"
        )
        stdout, stderr, code = proc.stdout, proc.stderr, proc.returncode
    except FileNotFoundError:
        stdout, stderr, code = "", "WSL not found. Run `bash tests/run_tests.sh` inside Ubuntu/WSL.", -1
    except subprocess.TimeoutExpired:
        stdout, stderr, code = "", "Test execution timed out after 60s.", -2

    passed = len(re.findall(r"^PASS:", stdout, re.MULTILINE))
    failed = len(re.findall(r"^FAIL:", stdout, re.MULTILINE))
    return {
        "exit_code": code,
        "stdout": stdout,
        "stderr": stderr,
        "passed": passed,
        "failed": failed,
        "duration_s": round(time.time() - t0, 2),
    }


def ssh_check(target):
    if not re.match(r"^[a-zA-Z0-9._-]+@[0-9a-zA-Z.:_-]+$", target or ""):
        return {"ok": False, "output": "Invalid user@host format"}
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "StrictHostKeyChecking=accept-new", target, "hostname && whoami"],
            capture_output=True, text=True, timeout=8, encoding="utf-8", errors="replace"
        )
        return {"ok": proc.returncode == 0, "output": (proc.stdout + proc.stderr).strip()}
    except Exception as e:
        return {"ok": False, "output": str(e)}


def ssh_exec(target, command, save_rel=None):
    if not re.match(r"^[a-zA-Z0-9._-]+@[0-9a-zA-Z.:_-]+$", target or ""):
        return {"ok": False, "exit_code": -1, "stdout": "", "stderr": "Invalid user@host"}
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", target, command],
            capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace"
        )
        saved_to = None
        if save_rel:
            safe_rel = os.path.normpath(save_rel).lstrip("\\/")
            dest = os.path.abspath(os.path.join(EVIDENCE_DIR, safe_rel))
            if dest.startswith(os.path.abspath(EVIDENCE_DIR)):
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "w", encoding="utf-8") as f:
                    f.write(proc.stdout)
                    if proc.stderr:
                        f.write("\n[stderr]\n" + proc.stderr)
                saved_to = safe_rel.replace("\\", "/")
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "saved_to": saved_to,
        }
    except Exception as e:
        return {"ok": False, "exit_code": -1, "stdout": "", "stderr": str(e)}


def run_summarize():
    bench_dir = os.path.join(EVIDENCE_DIR, "04_benchmark")
    charts_dir = os.path.join(EVIDENCE_DIR, "05_charts")
    os.makedirs(charts_dir, exist_ok=True)
    script = os.path.join(CROSSGUARD_DIR, "bench", "summarize.py")
    try:
        proc = subprocess.run(
            ["python", script, bench_dir],
            capture_output=True, text=True, timeout=30, encoding="utf-8", errors="replace"
        )
        for fn in ("results_summary.csv", "latency_boxplot.png"):
            src = os.path.join(bench_dir, fn)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(charts_dir, fn))
        summary_csv = ""
        sum_path = os.path.join(charts_dir, "results_summary.csv")
        if os.path.isfile(sum_path):
            with open(sum_path, "r", encoding="utf-8", errors="replace") as f:
                summary_csv = f.read()
        return {
            "ok": proc.returncode == 0,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "summary_csv": summary_csv,
            "has_boxplot": os.path.isfile(os.path.join(charts_dir, "latency_boxplot.png")),
        }
    except Exception as e:
        return {"ok": False, "stdout": "", "stderr": str(e), "summary_csv": "", "has_boxplot": False}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _read_json(self):
        ln = int(self.headers.get("Content-Length", 0))
        if ln <= 0:
            return {}
        return json.loads(self.rfile.read(ln).decode("utf-8"))

    def _send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            with open(os.path.join(UI_DIR, "index.html"), "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path == "/api/config":
            self._send_json(parse_conf())
        elif path == "/api/evidence":
            self._send_json(get_evidence_summary())
        elif path == "/api/files":
            self._send_json({"files": list_project_files()})
        elif path == "/api/file":
            rel = (qs.get("path") or [""])[0]
            target = os.path.abspath(os.path.join(ROOT_DIR, rel))
            if not target.startswith(os.path.abspath(ROOT_DIR)) or not os.path.isfile(target):
                self._send_json({"error": "File not found"}, 404)
                return
            with open(target, "r", encoding="utf-8", errors="replace") as f:
                self._send_json({"path": rel, "content": f.read()})
        elif path.startswith("/api/charts/"):
            fn = os.path.basename(path)
            p = os.path.join(EVIDENCE_DIR, "05_charts", fn)
            if not os.path.isfile(p):
                self._send_json({"error": "Chart not found"}, 404)
                return
            ctype = "image/png" if fn.endswith(".png") else "text/plain; charset=utf-8"
            with open(p, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/run-tests":
            self._send_json(run_offline_tests())
        elif path == "/api/ssh-check":
            body = self._read_json()
            self._send_json({
                "ubuntu": ssh_check(body.get("ubuntu")),
                "kali": ssh_check(body.get("kali")),
            })
        elif path == "/api/ssh-exec":
            body = self._read_json()
            self._send_json(ssh_exec(body.get("target"), body.get("command", ""), body.get("save_rel")))
        elif path == "/api/summarize":
            self._send_json(run_summarize())
        else:
            self._send_json({"error": "Not found"}, 404)


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    with ReusableTCPServer(("127.0.0.1", PORT), Handler) as httpd:
        print(f"CrossGuard Full UI running at http://127.0.0.1:{PORT}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down.")
