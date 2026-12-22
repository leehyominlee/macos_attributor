"""Dependencies, the double-click app and the progress page."""
from __future__ import annotations
import os, subprocess, sys

CCL_PKGS = ["Brotli", "zstd",
            "git+https://github.com/cclgroupltd/ccl_simplesnappy.git",
            "git+https://github.com/cclgroupltd/ccl_chromium_reader.git"]


def ensure_deps(auto=True):
    import importlib.util
    if importlib.util.find_spec("ccl_chromium_reader"):
        return True
    if not auto:
        return False
    print("[setup] ccl_chromium_reader (for Cowork parsing) not installed; installing once (network required)...")
    base = [sys.executable, "-m", "pip", "install", "--user", "--quiet",
            "--ignore-requires-python", "--disable-pip-version-check"]
    try:
        subprocess.run(base + CCL_PKGS, timeout=900,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    except Exception as e:
        print("[setup] installation failed (%s); Cowork falls back to regex (content kept, no timestamps)" % str(e)[:60])
        return False
    try:
        import site, importlib
        usp = site.getusersitepackages() if hasattr(site, "getusersitepackages") else None
        if usp and usp not in sys.path:
            sys.path.insert(0, usp)
        importlib.invalidate_caches()
    except Exception:
        pass
    ok = bool(importlib.util.find_spec("ccl_chromium_reader"))
    print("[setup] ccl %s" % ("installed; Cowork timestamps enabled" if ok
                              else "not available (regex fallback; may take effect on the next run)"))
    return ok


def env_banner():
    import shutil
    pyv = "%d.%d.%d" % sys.version_info[:3]
    lldb = "available" if shutil.which("lldb") else "missing (no memory dump)"
    sip = "?"
    try:
        s = subprocess.run(["csrutil", "status"], capture_output=True, text=True, timeout=8).stdout
        sip = "disabled (dump possible)" if "disabled" in s.lower() else "enabled (dump restricted)"
    except Exception:
        pass
    print("[env] Python %s · lldb %s · SIP %s" % (pyv, lldb, sip))


_APPLESCRIPT = r'''on run
  set appPath to POSIX path of (path to me)
  set appDir to do shell script "dirname " & quoted form of appPath
  set py to appDir & "/afa_live_v3.py"
  try
    do shell script "test -f " & quoted form of py
  on error
    display dialog "Place afa_live_v3.py in the same folder as this app." buttons {"OK"} with icon stop
    return
  end try
  set hasFDA to true
  try
    do shell script "test -r $HOME/Library/Application\\ Support/Knowledge/knowledgeC.db"
  on error
    set hasFDA to false
  end try
  if not hasFDA then
    do shell script "open 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles'"
    display dialog "Full Disk Access is required." & return & return & "Add this app (AI Forensic Attributor v3) to the list in the settings window that just opened, turn it on, and double-click this app again." buttons {"OK"} default button 1 with icon caution
    return
  end if
  set logf to appDir & "/afa_out_log.txt"
  set outDir to appDir & "/afa_out"
  set progHtml to outDir & "/_progress.html"
  set outHtml to outDir & "/attribution_live.html"
  do shell script "cd " & quoted form of appDir & " && mkdir -p " & quoted form of outDir & " && /usr/bin/python3 " & quoted form of py & " --init-progress"
  do shell script "open " & quoted form of progHtml
  do shell script "cd " & quoted form of appDir & " && /usr/bin/python3 " & quoted form of py & " --dump-live Claude --live-state --progress > " & quoted form of logf & " 2>&1" with administrator privileges
  try
    do shell script "open " & quoted form of outHtml
  end try
end run
'''


def make_app():
    import tempfile
    here = os.path.dirname(os.path.abspath(sys.argv[0])) or os.getcwd()
    app = os.path.join(here, "AI Forensic Attributor v3.app")
    src = os.path.join(tempfile.gettempdir(), "afa_launcher.applescript")
    open(src, "w", encoding="utf-8").write(_APPLESCRIPT)
    try:
        subprocess.run(["osacompile", "-o", app, src], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    except FileNotFoundError:
        print("[app] osacompile not found; the app can only be built on macOS."); return
    except subprocess.CalledProcessError as e:
        print("[app] build failed:", e); return
    import shutil, plistlib
    v1icon = None
    for cand in ("AI Forensic Attributor.app", "AI Forensic Attributor v2.app", "AI Forensic Attributor v3.app"):
        ic = os.path.join(here, cand, "Contents", "Resources", "AppIcon.icns")
        if os.path.isfile(ic) and os.path.abspath(ic) != os.path.abspath(
                os.path.join(app, "Contents", "Resources", "AppIcon.icns")):
            v1icon = ic; break
    if v1icon:
        try:
            shutil.copy2(v1icon, os.path.join(app, "Contents", "Resources", "AppIcon.icns"))
            ip = os.path.join(app, "Contents", "Info.plist")
            with open(ip, "rb") as f: pl = plistlib.load(f)
            pl["CFBundleIconFile"] = "AppIcon"
            with open(ip, "wb") as f: plistlib.dump(pl, f)
            os.utime(app, None)
            subprocess.run(["/usr/bin/touch", app], check=False)
            _ls = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
            subprocess.run([_ls, "-f", app], check=False)
            print("[app] If the old icon is still shown: killall Dock Finder (or log in again)")
            print("[app] v1 icon applied (AppIcon.icns)")
        except Exception as e:
            print("[app] icon skipped:", e)
    else:
        print("[app] v1 AppIcon.icns not found; using the default icon (place the v1 app here first to reuse its icon)")
    print("[app] app created:", app)
    print("      Double-click it in Finder: Full Disk Access prompt, password, then the report is generated and opened")


_PROG = {"on": False, "dir": None}


_PROG_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{refresh}<title>AI Forensic Attributor</title><style>
:root{{color-scheme:dark}}html,body{{height:100%}}
body{{margin:0;display:flex;align-items:center;justify-content:center;
font:15px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
background:#0f1115;color:#e8eaed}}
.card{{width:min(520px,86vw);text-align:center;padding:40px 34px;
background:#171a21;border:1px solid #262b36;border-radius:16px;
box-shadow:0 20px 60px rgba(0,0,0,.45)}}
h1{{font-size:17px;margin:0 0 4px;letter-spacing:.2px}}
.sub{{color:#9aa3b2;font-size:12px;margin:0 0 26px}}
.stage{{font-size:15px;font-weight:600;margin:0 0 14px;min-height:22px}}
.bar{{height:12px;border-radius:999px;background:#0b0d12;
border:1px solid #2a3140;overflow:hidden}}
.fill{{height:100%;width:{pct}%;border-radius:999px;
background:linear-gradient(90deg,#4f8cff,#7c5cff);
transition:width .5s ease}}
.pct{{margin:12px 0 0;font-size:13px;color:#aeb6c4;font-variant-numeric:tabular-nums}}
.hint{{margin:22px 0 0;font-size:12px;color:#6b7482}}
.spin{{display:inline-block;width:13px;height:13px;margin-right:7px;
vertical-align:-2px;border:2px solid #3a4150;border-top-color:#7c5cff;
border-radius:50%;animation:s .8s linear infinite}}
@keyframes s{{to{{transform:rotate(360deg)}}}}
.err{{color:#ff8a8a}}.err .fill{{background:#c0392b}}
</style></head><body><div class="card {cls}">
<h1>AI Forensic Attributor</h1>
<p class="sub">macOS AI agent anti-forensics — live collection</p>
<div class="stage">{spin}{stage}</div>
<div class="bar"><div class="fill"></div></div>
<div class="pct">{pct}%</div>
<div class="hint">{hint}</div>
</div></body></html>"""


def _make_readable(path):
    try:
        for root, dirs, files in os.walk(path):
            try:
                os.chmod(root, 0o755)
            except Exception:
                pass
            for fn in files:
                try:
                    os.chmod(os.path.join(root, fn), 0o644)
                except Exception:
                    pass
    except Exception:
        pass


def prog(pct, stage, done_url=None, error=False):
    if not _PROG["on"] or not _PROG["dir"]:
        return
    try:
        if done_url and not error:
            refresh = ('<meta http-equiv="refresh" content="1; url=%s">' % done_url)
            hint, spin, cls = "Opening the report...", "", ""
        elif error:
            refresh = ""
            hint = "Stopped by an error. See afa_out_log.txt."
            spin, cls = "", "err"
        else:
            refresh = '<meta http-equiv="refresh" content="1">'
            hint = "Keep this window open · the memory dump can take tens of seconds"
            spin, cls = '<span class="spin"></span>', ""
        htmls = _PROG_HTML.format(refresh=refresh, pct=max(0, min(100, int(pct))),
                                  stage=stage, hint=hint, spin=spin, cls=cls)
        os.makedirs(_PROG["dir"], exist_ok=True)
        pp = os.path.join(_PROG["dir"], "_progress.html")
        with open(pp, "w", encoding="utf-8") as f:
            f.write(htmls)
        try:
            os.chmod(_PROG["dir"], 0o755)
            os.chmod(pp, 0o644)
        except Exception:
            pass
    except Exception:
        pass
