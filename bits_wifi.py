#!/usr/bin/env python3
"""
BITS Wi-Fi auto-login (macOS).

    bitswifi            join BITS Wi-Fi, log in, keep you logged in in the background
    bitswifi status     are we on BITS / online / is auto-login running?
    bitswifi log        watch what it's doing
    bitswifi stop       stop auto-login
    bitswifi setup      (re)enter username / password / preferred network

It stops on its own when you switch to another network or turn Wi-Fi off.
Only uses the Python standard library.
"""
import argparse
import atexit
import configparser
import getpass
import http.cookiejar
import logging
import os
import re
import signal
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

NETWORKS = {"student": "BITS-STUDENT", "staff": "BITS-STAFF"}
DEFAULT_PROBE_URL = "http://captive.apple.com/hotspot-detect.html"
PROBE_OK_TEXT = "Success"
SCRIPT_PATH = Path(__file__).resolve()
DEFAULT_CONFIG = SCRIPT_PATH.parent / "config.ini"
PID_FILE = Path.home() / ".cache/bits-wifi.pid"
BITS_DHCP_DOMAIN = "bits-pilani.ac.in"
LOG_FILE = Path.home() / "Library/Logs/bits-wifi.log"
UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                    "(KHTML, like Gecko) Version/17.0 Safari/605.1.15"}
AUTH_FAIL_PATTERNS = re.compile(
    r"authentication failed|invalid (user|credential|password)|incorrect|login failed|"
    r"wrong password|failed to authenticate", re.I)

log = logging.getLogger("bits-wifi")


# ----------------------------------------------------------------------------- config

class Config:
    def __init__(self, path: Path):
        if not path.exists():
            sys.exit(f"Config not found: {path}  (run: bitswifi setup)")
        self._secure_permissions(path)
        cp = configparser.ConfigParser(interpolation=None)
        cp.read(path)
        self.username = cp.get("account", "username", fallback="").strip()
        self.password = cp.get("account", "password", fallback="").strip()
        self.network = cp.get("wifi", "network", fallback="ask").strip().lower()
        self.wifi_password = cp.get("wifi", "wifi_password", fallback="").strip()
        self.fallback = cp.getboolean("wifi", "fallback_to_other", fallback=True)
        self.check_interval = cp.getint("behaviour", "check_interval", fallback=20)
        self.keepalive_interval = cp.getint("behaviour", "keepalive_interval", fallback=0)
        self.verify_cert = cp.getboolean("behaviour", "verify_portal_cert", fallback=False)
        self.probe_url = os.environ.get("BITS_WIFI_PROBE_URL") or cp.get(
            "behaviour", "probe_url", fallback=DEFAULT_PROBE_URL).strip()
        if not self.username or not self.password:
            sys.exit(f"Fill in [account] username and password in {path}")

    @staticmethod
    def _secure_permissions(path: Path):
        mode = path.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            os.chmod(path, 0o600)
            print(f"note: {path.name} was readable by other users; tightened permissions to 600.")


# ----------------------------------------------------------------------------- wifi (macOS)

def sh(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:  # noqa: BLE001
        return f"Error: {e}"


def wifi_interface():
    out = sh(["networksetup", "-listallhardwareports"])
    m = re.search(r"Hardware Port: (?:Wi-Fi|AirPort)\s*\nDevice: (\S+)", out)
    return m.group(1) if m else "en0"


def current_ssid(iface):
    """Best effort; newer macOS versions sometimes hide the SSID. Returns None if unknown."""
    m = re.search(r"Current Wi-Fi Network: (.+)", sh(["networksetup", "-getairportnetwork", iface]))
    if m:
        return m.group(1).strip()
    m = re.search(r"^\s+SSID : (.+)$", sh(["ipconfig", "getsummary", iface]), re.M)
    if m and "redacted" not in m.group(1).lower():
        return m.group(1).strip()
    return None


def has_ip(iface):
    return bool(sh(["ipconfig", "getifaddr", iface]).strip())


def join_network(iface, ssid, wifi_password=""):
    log.info("Joining %s ...", ssid)
    sh(["networksetup", "-setairportpower", iface, "on"])
    cmd = ["networksetup", "-setairportnetwork", iface, ssid]
    if wifi_password:
        cmd.append(wifi_password)
    out = sh(cmd).strip()
    if re.search(r"could not|failed|error", out, re.I):
        log.warning("Could not join %s: %s", ssid, out)
        return False
    for _ in range(45):  # wait for WPA2 handshake + DHCP (can take ~30s)
        if has_ip(iface):
            log.info("Joined %s", ssid)
            return True
        time.sleep(1)
    log.warning("Joined %s but got no IP address yet", ssid)
    return False


# ----------------------------------------------------------------------------- http helpers

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Http:
    def __init__(self, verify_cert):
        ctx = ssl.create_default_context()
        if not verify_cert:  # campus firewalls usually use self-signed certificates
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.jar = http.cookiejar.CookieJar()
        https = urllib.request.HTTPSHandler(context=ctx)
        cookies = urllib.request.HTTPCookieProcessor(self.jar)
        self.follow = urllib.request.build_opener(https, cookies)
        self.nofollow = urllib.request.build_opener(https, cookies, _NoRedirect())

    def request(self, url, data=None, follow=True, timeout=10):
        """Returns (status, final_url, headers, body). Raises URLError/OSError on network failure."""
        body_bytes = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body_bytes, headers=UA)
        opener = self.follow if follow else self.nofollow
        try:
            r = opener.open(req, timeout=timeout)
            return r.status, r.geturl(), r.headers, r.read(512_000).decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, url, e.headers, e.read(512_000).decode(errors="replace")


JS_REDIRECT = [
    re.compile(r"""(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']""", re.I),
    re.compile(r"""location\.replace\(\s*["']([^"']+)["']""", re.I),
    re.compile(r"""http-equiv=["']?refresh["']?[^>]*content=["']?\s*\d+\s*;\s*url=([^"'>\s]+)""", re.I),
]


def find_redirect(body):
    for rx in JS_REDIRECT:
        m = rx.search(body)
        if m:
            return m.group(1)
    return None


class FormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.forms, self._cur = [], None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "button") and self._cur is not None:
            a.setdefault("type", "text" if tag == "input" else "submit")
            self._cur["inputs"].append(a)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


# ----------------------------------------------------------------------------- portal logic

class Portal:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.http = Http(cfg.verify_cert)
        self.keepalive_url = None
        self.keepalive_every = 0
        self.next_keepalive = 0.0

    def probe(self):
        """('online', None) | ('captive', portal_url) | ('offline', None)"""
        try:
            code, _, headers, body = self.http.request(self.cfg.probe_url, follow=False, timeout=8)
        except (urllib.error.URLError, OSError, ValueError):
            return "offline", None
        if code == 200 and PROBE_OK_TEXT in body and "<form" not in body.lower():
            return "online", None
        target = headers.get("Location") if 300 <= code < 400 else None
        target = target or find_redirect(body)
        if target:
            return "captive", urllib.parse.urljoin(self.cfg.probe_url, target)
        if "<form" in body.lower():
            return "captive", self.cfg.probe_url  # portal page served inline
        return "captive", None

    def _load_login_form(self, url):
        """Follow redirects (HTTP and JS) until we reach a page with a password form."""
        for _ in range(6):
            _, final_url, _, body = self.http.request(url)
            p = FormParser()
            p.feed(body)
            for form in p.forms:
                if any(i.get("type", "").lower() == "password" for i in form["inputs"]):
                    return final_url, form
            nxt = find_redirect(body)
            if not nxt:
                break
            url = urllib.parse.urljoin(final_url, nxt)
        return None, None

    def _fill(self, form):
        data, user_done = {}, False
        for i in form["inputs"]:
            name, typ = i.get("name"), i.get("type", "text").lower()
            if not name:
                continue
            if typ == "password":
                data[name] = self.cfg.password
            elif typ in ("text", "email") and not user_done:
                data[name] = self.cfg.username
                user_done = True
            elif typ in ("checkbox", "radio"):
                if "checked" in i:
                    data[name] = i.get("value", "on")
            elif typ == "submit":
                data.setdefault(name, i.get("value", ""))
            else:  # hidden etc. (FortiGate: "magic", "4Tredir")
                data[name] = i.get("value", "")
        return data

    def login(self, portal_url):
        if not portal_url:
            log.warning("Captive portal detected but couldn't find its URL")
            return False
        log.info("Login page detected: %s", portal_url)
        try:
            page_url, form = self._load_login_form(portal_url)
            if not form:
                log.warning("Couldn't find a login form on the portal page")
                return False
            action = urllib.parse.urljoin(page_url, form["action"] or page_url)
            data = self._fill(form)
            log.info("Submitting credentials to %s", action)
            if form["method"] == "post":
                _, final_url, _, body = self.http.request(action, data=data)
            else:
                sep = "&" if "?" in action else "?"
                _, final_url, _, body = self.http.request(action + sep + urllib.parse.urlencode(data))
        except (urllib.error.URLError, OSError, ValueError) as e:
            log.warning("Login request failed: %s", e)
            return False

        if AUTH_FAIL_PATTERNS.search(body):
            log.error("Portal rejected the login -- check username/password in config.ini")
            return "bad-credentials"
        self._remember_keepalive(final_url, body)
        time.sleep(2)
        state, _ = self.probe()
        if state == "online":
            log.info("Logged in -- internet is up.")
            return True
        log.warning("Submitted the form but internet still isn't reachable (state: %s)", state)
        return False

    def _remember_keepalive(self, base, body):
        m = re.search(r"""["']([^"']*keepalive\?[^"']*)["']""", body, re.I)
        if not m:
            return
        self.keepalive_url = urllib.parse.urljoin(base, m.group(1))
        self._set_keepalive_interval(body)
        log.info("Keepalive URL: %s (every %ds)", self.keepalive_url, self.keepalive_every)

    def _set_keepalive_interval(self, body):
        if self.cfg.keepalive_interval > 0:
            self.keepalive_every = self.cfg.keepalive_interval
        else:
            m = re.search(r"countDownTime\s*=\s*(\d+)", body) or \
                re.search(r"""http-equiv=["']?refresh["']?[^>]*content=["']?\s*(\d+)""", body, re.I)
            secs = int(m.group(1)) if m else 300
            self.keepalive_every = max(60, min(secs // 2, 1800))  # refresh well before expiry
        self.next_keepalive = time.time() + self.keepalive_every

    def maybe_keepalive(self):
        if not self.keepalive_url or time.time() < self.next_keepalive:
            return
        try:
            _, _, _, body = self.http.request(self.keepalive_url)
            log.info("Session refreshed (keepalive)")
            self._set_keepalive_interval(body)
        except (urllib.error.URLError, OSError) as e:
            log.warning("Keepalive failed: %s", e)
            self.next_keepalive = time.time() + 30

    def forget_session(self):
        self.keepalive_url = None



# ----------------------------------------------------------------------------- network identity

def wifi_power_on(iface):
    return bool(re.search(r":\s*On\b", sh(["networksetup", "-getairportpower", iface])))


def on_bits_network(iface):
    """True / False when we can tell, None while Wi-Fi has no IP address.
    macOS usually hides the SSID, so fall back to the DHCP domain the campus hands out."""
    if not has_ip(iface):
        return None
    ssid = current_ssid(iface)
    if ssid:
        return ssid in NETWORKS.values()
    return BITS_DHCP_DOMAIN in sh(["ipconfig", "getpacket", iface]).lower()


# ----------------------------------------------------------------------------- main loop

def choose_network(cli_choice, cfg):
    choice = (cli_choice or cfg.network or "ask").lower()
    if choice in NETWORKS:
        return choice
    if sys.stdin.isatty():
        while True:
            ans = input("Which network? [1] BITS-STUDENT  [2] BITS-STAFF : ").strip().lower()
            if ans in ("1", "student", "s", ""):
                return "student"
            if ans in ("2", "staff"):
                return "staff"
    return "student"


def ensure_wifi(iface, cfg, preferred):
    order = [NETWORKS[preferred]]
    if cfg.fallback:
        order += [s for s in NETWORKS.values() if s not in order]
    for ssid in order:
        if join_network(iface, ssid, cfg.wifi_password):
            return ssid
    return None


def run(cfg, network, once=False, manage_wifi=True):
    """once=True: get online and return 0/1.  once=False: keep the session alive until
    the user switches to another network or turns Wi-Fi off."""
    iface = wifi_interface()
    portal = Portal(cfg)

    if manage_wifi:
        if on_bits_network(iface):
            log.info("On BITS Wi-Fi")
        elif not ensure_wifi(iface, cfg, network):
            log.error("Couldn't join BITS Wi-Fi (out of range?)")
            return 1

    backoff_until = 0.0
    last_state = None
    offline_rounds = not_bits_rounds = 0
    no_ip_since = 0.0
    while True:
        if manage_wifi and not once:
            if not wifi_power_on(iface):
                log.info("Wi-Fi was turned off -- stopping.")
                return 0
            where = on_bits_network(iface)
            if where is False:
                not_bits_rounds += 1
                if not_bits_rounds >= 2:  # confirm twice; DHCP info can lag a moment while switching
                    log.info("You switched to another network -- stopping. Run `bitswifi` to come back.")
                    return 0
                time.sleep(3)
                continue
            not_bits_rounds = 0
            if where is None:  # no IP: probably waking from sleep; macOS usually rejoins on its own
                no_ip_since = no_ip_since or time.time()
                if time.time() - no_ip_since > 60:
                    log.info("Wi-Fi has been disconnected for a minute; rejoining BITS")
                    ensure_wifi(iface, cfg, network)
                    no_ip_since = 0.0
                time.sleep(5)
                continue
            no_ip_since = 0.0

        state, portal_url = portal.probe()
        if state != last_state:
            log.info("Status: %s", state)
            last_state = state

        if state == "online":
            offline_rounds = 0
            portal.maybe_keepalive()
            if once:
                return 0
        elif state == "captive" and time.time() >= backoff_until:
            portal.forget_session()
            result = portal.login(portal_url)
            if result is True:
                last_state = "online"
                if once:
                    return 0
            elif result == "bad-credentials":
                if once:
                    return 1
                backoff_until = time.time() + 600  # avoid getting the account locked
                log.info("Pausing login attempts for 10 minutes")
            else:
                backoff_until = time.time() + 15
        elif state == "offline":
            portal.forget_session()
            offline_rounds += 1
            if once and offline_rounds >= 6:
                log.error("No internet even without a login page; giving up")
                return 1

        time.sleep(cfg.check_interval if state == "online" else 5)


# ----------------------------------------------------------------------------- background process

def running_pid():
    try:
        pid = int(PID_FILE.read_text().strip())
        os.kill(pid, 0)
    except (OSError, ValueError):
        return None
    return pid if "bits_wifi.py" in sh(["ps", "-p", str(pid), "-o", "command="]) else None


def claim_pidfile():
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(os.getpid()))

    def cleanup():
        if running_pid() == os.getpid():
            PID_FILE.unlink(missing_ok=True)
    atexit.register(cleanup)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))


def start(cfg, cfg_path, network, manage_wifi):
    pid = running_pid()
    if pid:
        print(f"Already running in the background (pid {pid}).  bitswifi status | log | stop")
        return 0
    if run(cfg, network, once=True, manage_wifi=manage_wifi) != 0:
        print("\nCouldn't get you online -- see the messages above.")
        return 1
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(SCRIPT_PATH), "--config", str(cfg_path), "--network", network, "run"]
    if not manage_wifi:
        cmd.append("--no-wifi")
    with open(LOG_FILE, "a") as logf:
        subprocess.Popen(cmd, stdout=logf, stderr=logf, stdin=subprocess.DEVNULL, start_new_session=True)
    print("\n✓ Online. Keeping you logged in in the background -- you can close this terminal.\n"
          "  It stops by itself if you switch to another network or turn Wi-Fi off.\n"
          "  bitswifi status | bitswifi log | bitswifi stop")
    return 0


def stop():
    pid = running_pid()
    if not pid:
        print("Not running.")
        return 0
    os.kill(pid, signal.SIGTERM)
    print("Stopped. (Wi-Fi stays connected; it just won't re-login automatically.)")
    return 0


def status(cfg):
    iface = wifi_interface()
    where = on_bits_network(iface)
    pid = running_pid()
    print(f"Wi-Fi:      {'BITS' if where else 'not BITS' if where is False else 'not connected'}")
    print(f"Internet:   {Portal(cfg).probe()[0]}")
    print(f"Auto-login: {f'running (pid {pid})' if pid else 'not running'}")
    return 0


# ----------------------------------------------------------------------------- setup

def setup(path: Path):
    print("BITS Wi-Fi setup -- saved to", path)
    username = input("Portal username: ").strip()
    password = getpass.getpass("Portal password (hidden): ")
    ans = input("Network: [1] BITS-STUDENT  [2] BITS-STAFF  [3] ask every time  (default 1): ").strip()
    network = {"2": "staff", "3": "ask"}.get(ans, "student")
    body = SETUP_TEMPLATE.format(username=username, password=password, network=network)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(body)
    os.chmod(path, 0o600)
    print("Saved (readable only by you). Now just run:  bitswifi")
    return 0


SETUP_TEMPLATE = """\
[account]
username = {username}
password = {password}

[wifi]
; student | staff | ask
network = {network}
; Only needed if macOS doesn't already remember the Wi-Fi password
wifi_password =
; If the preferred network isn't in range, try the other one
fallback_to_other = true

[behaviour]
; Seconds between "am I still online?" checks
check_interval = 20
; Seconds between session keepalive pings. 0 = use the portal's own timer
keepalive_interval = 0
; Campus firewalls usually use self-signed certificates
verify_portal_cert = false
"""


# ----------------------------------------------------------------------------- cli

def main():
    ap = argparse.ArgumentParser(
        prog="bitswifi", description="BITS Wi-Fi auto-login",
        epilog="commands: start (default), stop, status, log, setup, run (foreground), login (once)")
    ap.add_argument("command", nargs="?", default="start",
                    choices=["start", "stop", "status", "log", "setup", "run", "login"])
    ap.add_argument("--network", choices=list(NETWORKS), help="student or staff (overrides config)")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    ap.add_argument("--no-wifi", action="store_true", help="don't touch Wi-Fi, only handle the login page")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    cfg_path = args.config.resolve()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s  %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    if args.command == "setup":
        return setup(cfg_path)
    if args.command == "stop":
        return stop()
    if args.command == "log":
        os.execvp("tail", ["tail", "-n", "40", "-f", str(LOG_FILE)])
    if not cfg_path.exists():
        print("Not set up yet -- running setup first.\n")
        setup(cfg_path)
    cfg = Config(cfg_path)
    if args.command == "status":
        return status(cfg)

    network = choose_network(args.network, cfg)
    try:
        if args.command == "start":
            return start(cfg, cfg_path, network, not args.no_wifi)
        if args.command == "run":
            if running_pid():
                sys.exit("Already running in the background; use `bitswifi stop` first.")
            claim_pidfile()
            log.info("Auto-login running (preferred network %s)", NETWORKS[network])
        return run(cfg, network, once=(args.command == "login"), manage_wifi=not args.no_wifi)
    except KeyboardInterrupt:
        log.info("Stopped.")
        return 0
    finally:
        if args.command == "run":
            log.info("Auto-login stopped.")


if __name__ == "__main__":
    sys.exit(main() or 0)
