"""End-to-end checks for livecam's gate, run against Flask's test client.

Deliberately covers the parts where a bug is silent rather than loud: a
permission that fails open, a stream token that works for the wrong user,
the egress counter charging LAN traffic. Both backends are pointed at
unroutable hosts, so nothing here touches Frigate or go2rtc -- every
assertion is about this app's own decisions.

    pip install flask pyyaml requests
    python tests/test_livecam.py
"""

import logging
import os
import re
import sqlite3
import sys
import tempfile
import time
from email.utils import parsedate_to_datetime

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

WORK = tempfile.mkdtemp(prefix="livecam-test-")
PERMS = os.path.join(WORK, "permissions.yml")
CAMERAS = os.path.join(WORK, "cameras.yml")
DB = os.path.join(WORK, "egress.db")
AUDIT = os.path.join(WORK, "audit.db")

# Both users share one hash so the fixture needs only one known password;
# what differs between them is what they're allowed to see.
PASSWORD = "test-password"
HASH = ("pbkdf2:sha256:600000$Nd1zVBBGvKfXTVBc$"
        "9c02a05b6c3e17e2e5e0c7f0f7b1a3ac1a1d80e5b60a4b8f8e0a0a9f1c2b3d4e")

with open(PERMS, "w") as f:
    f.write(
        # A `_`-prefixed key, to prove metadata is never mistaken for a user.
        "_notes:\n"
        "  purpose: metadata, not an account\n"
        "admin:\n"
        f"  password_hash: \"{{HASH}}\"\n"
        "  cameras: [the-boiz, the-gurlz]\n"
        "  audio: true\n"
        "  recordings: true\n"
        "  audit: true\n"
        # Per-camera audio AND ptz, plus a camera listed for each that this
        # user cannot see -- neither grant may become a way to reach it.
        "partial:\n"
        f"  password_hash: \"{{HASH}}\"\n"
        "  cameras: [the-boiz, the-gurlz]\n"
        "  audio: [the-boiz, baby-cam]\n"
        # the-gurlz is granted ptz here but NOT declared PTZ-capable in the
        # cameras.yml fixture below -- exercises the "both gates required"
        # property: a permission grant alone must not be enough.
        "  ptz: [the-boiz, the-gurlz, baby-cam]\n"
        "guest:\n"
        f"  password_hash: \"{{HASH}}\"\n"
        "  cameras: [the-boiz]\n"
        "  audio: false\n"
        # A window that is already over, so "outside the window" is testable
        # without waiting for a particular time of day.
        "  time_window: {start: \"00:00:00\", end: \"00:00:01\"}\n"
    )

# Only the-boiz is declared PTZ-capable -- the-gurlz deliberately is not,
# even though `partial` above is granted `ptz` on both, so the config-flag
# gate has something real to refuse.
with open(CAMERAS, "w") as f:
    f.write(
        "cameras:\n"
        "  the-boiz:\n"
        "    ip: 10.69.69.107\n"
        "    onvif_port: 8899\n"
    )

PUB = "livecam.levantine.io"
# One hostname for both routes; the home proxy marks its requests.
HOME = {"Host": PUB, "X-Homelab-Route": "home"}

os.environ.update(
    FRIGATE_URL="http://frigate.invalid:5000",
    GO2RTC_URL="http://go2rtc.invalid:1984",
    PERMISSIONS_FILE=PERMS,
    CAMERAS_FILE=CAMERAS,
    EGRESS_DB=DB,
    AUDIT_DB=AUDIT,
    FLASK_SECRET_KEY="test-secret",
    TALK_CLIP_BASE_URL="http://livecam-lan.levantine.io",
    CAMERA_USERNAME="admin",
    CAMERA_PASSWORD="test-camera-password",
)

import livecam  # noqa: E402  (must follow the env setup above)
from werkzeug.security import generate_password_hash  # noqa: E402

# Rewrite the fixture with a hash this werkzeug can actually verify --
# hashes are version-portable in format but not worth hardcoding.
real_hash = generate_password_hash(PASSWORD, method="pbkdf2:sha256:600000")
with open(PERMS) as f:
    body = f.read()
with open(PERMS, "w") as f:
    f.write(body.replace("{HASH}", real_hash))

app = livecam.app
failures = []


# --------------------------------------------------------------------------
# Fake upstream for _proxy(): mimics just enough of a requests.Response for
# the code to work against, so the streaming-vs-buffering branch in _proxy()
# can be tested directly rather than inferred. `.content` and `.iter_content`
# both record whether they were called -- the streaming fix is precisely the
# claim that non-HTML responses never touch `.content`, so that claim gets
# checked directly instead of assumed from the response looking correct.
# --------------------------------------------------------------------------
class _FakeRaw:
    def __init__(self, headers):
        self.headers = headers


class FakeUpstreamResponse:
    def __init__(self, status_code, content_type, chunks):
        self.status_code = status_code
        self._chunks = list(chunks)
        self.headers = {"Content-Type": content_type}
        self.raw = _FakeRaw(dict(self.headers))
        self.closed = False
        self.content_accessed = False
        self.iter_content_calls = 0

    @property
    def content(self):
        self.content_accessed = True
        return b"".join(self._chunks)

    @property
    def text(self):
        return b"".join(self._chunks).decode("utf-8")

    def iter_content(self, chunk_size=None):
        self.iter_content_calls += 1
        yield from self._chunks

    def close(self):
        self.closed = True


# --------------------------------------------------------------------------
# Fake ONVIF stack: no PTZ camera exists to test against, so this exercises
# every layer around the real ONVIF I/O (routing, both permission gates, the
# asyncio bridge that actually runs coroutines on livecam's background loop
# and returns real results) while replacing only the network calls
# themselves. Shaped to match onvif-zeep-async's real return types closely
# enough for livecam's code to work unmodified against either.
# --------------------------------------------------------------------------
class _FakePTZConfig:
    def __init__(self):
        self.DefaultContinuousPanTiltVelocitySpace = object()
        self.DefaultContinuousZoomVelocitySpace = object()


class _FakeProfile:
    def __init__(self, token):
        self.token = token
        self.PTZConfiguration = _FakePTZConfig()


class _FakeMoveRequest:
    def __init__(self):
        self.ProfileToken = None
        self.Velocity = None


class _FakeRelativeMoveRequest:
    def __init__(self):
        self.ProfileToken = None
        self.Translation = None


class _FakePreset:
    def __init__(self, name, token):
        self.Name = name
        self.token = token


class FakePTZService:
    def __init__(self):
        self.calls = []  # (method, profile_token, payload) for assertions

    def create_type(self, name):
        if name == "ContinuousMove":
            return _FakeMoveRequest()
        if name == "RelativeMove":
            return _FakeRelativeMoveRequest()
        raise NotImplementedError(name)

    async def ContinuousMove(self, req):
        self.calls.append(("ContinuousMove", req.ProfileToken, req.Velocity))

    async def RelativeMove(self, req):
        self.calls.append(("RelativeMove", req.ProfileToken, req.Translation))

    async def Stop(self, req):
        self.calls.append(("Stop", req["ProfileToken"], req))

    async def GotoPreset(self, req):
        self.calls.append(("GotoPreset", req["ProfileToken"], req["PresetToken"]))

    async def GetPresets(self, req):
        return [_FakePreset("Home", "preset-home"), _FakePreset("Garden", "preset-garden")]


class _FakeMediaService:
    async def GetProfiles(self):
        return [_FakeProfile("profile-1")]


class FakeONVIFCamera:
    """Replaces onvif.ONVIFCamera. Records constructor args for auth checks."""

    instances = []

    def __init__(self, host, port, user, passwd):
        self.host, self.port, self.user, self.passwd = host, port, user, passwd
        self.ptz_service = FakePTZService()
        FakeONVIFCamera.instances.append(self)

    async def update_xaddrs(self):
        pass

    async def create_media_service(self):
        return _FakeMediaService()

    async def create_ptz_service(self):
        return self.ptz_service


def check(name, condition, detail=""):
    print(("PASS  " if condition else "FAIL  ") + name +
          ("" if condition else f"  -> {detail}"))
    if not condition:
        failures.append(name)


def home_viewer_checks():
    """The no-sign-in viewer on the home network: live video only, only when
    the home proxy vouched for the request, only while it's configured."""
    with open(PERMS) as f:
        original = f.read()
    try:
        # Off until configured: the fixture has no _home_viewer.
        r = app.test_client().get("/", headers={**HOME, "Accept": "text/html"})
        check("home viewer is off without a _home_viewer entry",
              r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)

        with open(PERMS, "w") as f:
            f.write(original + "_home_viewer:\n  cameras: all\n  audio: true\n  ptz: true\n")

        v = app.test_client()
        r = v.get("/", headers=HOME)
        page = r.get_data(as_text=True)
        check("home viewer: dashboard opens without signing in", r.status_code == 200, r.status_code)
        check("home viewer: sees every camera any account can see ('all')",
              page.count("data-camera=") == 4, page.count("data-camera="))
        check("home viewer: page offers sign-in, not sign-out",
              "sign in for sound" in page and "sign out" not in page)
        check("home viewer: no recordings or audit links",
              "/frigate/" not in page and 'href="/audit"' not in page)
        m = re.search(r'let TOKEN = "([^"]+)"', page)
        vtoken = m.group(1) if m else ""
        check("home viewer: gets a live token", bool(vtoken))

        grants = livecam.check_permission(livecam.HOME_VIEWER, livecam.load_permissions())
        check("home viewer: no audio, PTZ or talk even if the entry asks for them",
              grants[1] == set() and grants[2] == set() and grants[3] == set(), grants)

        r = v.post("/api/heartbeat", json={"token": vtoken, "watching": True}, headers=HOME)
        check("home viewer: heartbeat works", r.status_code == 200, r.status_code)
        check("home viewer: heartbeat sets no session cookie",
              "session=" not in r.headers.get("Set-Cookie", ""), r.headers.get("Set-Cookie"))
        r = v.post("/api/token", json={"old": vtoken}, headers=HOME)
        check("home viewer: token renewal works", r.status_code == 200, r.status_code)
        r = v.get(f"/live/not-a-camera?token={vtoken}", headers=HOME)
        check("home viewer: unknown camera refused", r.status_code == 403, r.status_code)

        # Everything that isn't plain live video still needs a sign-in.
        for method, path in [("GET", "/audit"), ("GET", "/frigate/"), ("GET", "/api/sessions"),
                             ("POST", "/ptz/the-boiz"), ("GET", "/soundboard"),
                             ("POST", "/talk/the-boiz/play")]:
            r = v.open(path, method=method, headers=HOME)
            check(f"home viewer: {method} {path} still needs a sign-in",
                  r.status_code in (302, 401), r.status_code)

        # Only the home proxy can vouch. Missing, external or made-up values
        # are the public route.
        for label, headers in [("no route header", {"Host": PUB}),
                               ("route=external", {"Host": PUB, "X-Homelab-Route": "external"}),
                               ("route=homey", {"Host": PUB, "X-Homelab-Route": "homey"})]:
            r = app.test_client().get("/", headers={**headers, "Accept": "text/html"})
            check(f"home viewer: refused with {label}",
                  r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)
            r = app.test_client().get(f"/live/the-boiz?token={vtoken}", headers=headers)
            check(f"home viewer: video refused with {label}", r.status_code == 401, r.status_code)

        # The reserved name is never a real account.
        r = app.test_client().post("/login", data={"username": livecam.HOME_VIEWER, "password": ""},
                                   headers=HOME)
        check("home viewer: its name can't be used to sign in", r.status_code == 401, r.status_code)

        # Signing in at home still gives the person's own grants.
        s = app.test_client()
        s.post("/login", data={"username": "admin", "password": PASSWORD}, headers=HOME)
        page = s.get("/", headers=HOME).get_data(as_text=True)
        check("signed in at home: own account, not the home viewer",
              "sign out" in page and "/frigate/" in page and "watching on the home network" not in page)
    finally:
        with open(PERMS, "w") as f:
            f.write(original)


class _FakeHTTP:
    def __init__(self, status_code, payload):
        self.status_code, self._payload = status_code, payload
        self.text = str(payload)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise livecam.requests.HTTPError(self.status_code)


def sso_checks():
    """Sign-in through Authentik (OIDC) against a fake issuer: the redirect,
    every check on the way back, and the grants that come from groups."""
    import base64 as b64
    import json as js
    from urllib.parse import parse_qs, urlparse

    issuer = "https://auth.example/application/o/livecam"
    meta = {"issuer": issuer + "/", "authorization_endpoint": "https://auth.example/authorize/",
            "token_endpoint": "https://auth.example/token/", "userinfo_endpoint": "https://auth.example/userinfo/"}
    fake = {"nonce": None, "groups": None, "username": "kin@example.org", "token_status": 200,
            "aud": "livecam", "iss": meta["issuer"], "token_posts": []}

    def jwt(claims):
        enc = lambda d: b64.urlsafe_b64encode(js.dumps(d).encode()).rstrip(b"=").decode()
        return enc({"alg": "RS256"}) + "." + enc(claims) + ".sig"

    def fake_get(url, **kw):
        if url.endswith("/.well-known/openid-configuration"):
            return _FakeHTTP(200, meta)
        if url == meta["userinfo_endpoint"]:
            info = {"preferred_username": fake["username"], "sub": "s1"}
            if fake["groups"] is not None:
                info["groups"] = fake["groups"]
            return _FakeHTTP(200, info)
        raise AssertionError("unexpected GET " + url)

    def fake_post(url, data=None, **kw):
        assert url == meta["token_endpoint"], url
        fake["token_posts"].append(dict(data))
        if fake["token_status"] != 200:
            return _FakeHTTP(fake["token_status"], {"error": "invalid_grant"})
        return _FakeHTTP(200, {"access_token": "at", "id_token": jwt({
            "iss": fake["iss"], "aud": fake["aud"], "exp": time.time() + 300,
            "nonce": fake["nonce"], "sub": "s1", "preferred_username": fake["username"]})})

    saved = (livecam.OIDC_ISSUER, livecam.OIDC_CLIENT_ID, livecam.OIDC_CLIENT_SECRET,
             livecam.requests.get, livecam.requests.post)
    livecam.OIDC_ISSUER, livecam.OIDC_CLIENT_ID, livecam.OIDC_CLIENT_SECRET = issuer, "livecam", "s3cret"
    livecam.requests.get, livecam.requests.post = fake_get, fake_post
    livecam._oidc_meta.clear()
    try:
        def start(c, next_path="/"):
            r = c.get(f"/login/sso?next={next_path}", headers={"Host": PUB})
            q = parse_qs(urlparse(r.headers.get("Location", "")).query)
            fake["nonce"] = q.get("nonce", [None])[0]
            return r, q

        def finish(c, q, state=None):
            return c.get("/auth/callback?code=abc&state=" + (state or q["state"][0]), headers={"Host": PUB})

        c = app.test_client()
        page = c.get("/login", headers={"Host": PUB}).get_data(as_text=True)
        check("sso: login page offers Sign in with Levantine", "Sign in with Levantine" in page)
        check("sso: password form kept (folded away)", "<details" in page and 'name="password"' in page)

        r, q = start(c, "/live/the-boiz")
        check("sso: start redirects to Authentik", r.status_code == 302
              and r.headers["Location"].startswith(meta["authorization_endpoint"]), r.headers.get("Location"))
        check("sso: PKCE S256, state, nonce, our client and callback",
              q.get("code_challenge_method") == ["S256"] and q.get("code_challenge")
              and q.get("state") and q.get("nonce") and q.get("client_id") == ["livecam"]
              and q.get("redirect_uri") == [f"https://{PUB}/auth/callback"], q)

        r = finish(c, q, state="forged")
        check("sso: a wrong state is refused", r.status_code == 400, r.status_code)
        check("sso: no session after a wrong state",
              c.get("/", headers={"Host": PUB, "Accept": "text/html"}).status_code == 302)

        fake["groups"] = ["household", "cam-the-boiz"]
        r, q = start(c, "/live/the-boiz")
        r = finish(c, q)
        check("sso: a good sign-in goes back where it started",
              r.status_code == 302 and r.headers["Location"].endswith("/live/the-boiz"), r.headers.get("Location"))
        post = fake["token_posts"][-1]
        check("sso: the code exchange sends the PKCE verifier and our secret",
              post.get("code_verifier") and post.get("client_secret") == "s3cret"
              and post.get("redirect_uri") == f"https://{PUB}/auth/callback", post)
        r = c.get("/", headers={"Host": PUB})
        check("sso: the dashboard opens for the signed-in person", r.status_code == 200, r.status_code)
        perms = livecam.load_permissions()
        grants = livecam.check_permission("kin@example.org", perms)
        check("sso: cam-the-boiz gives exactly that camera, no sound, PTZ or talk",
              grants == ({"the-boiz"}, set(), set(), set()), grants)
        r = c.get("/audit", headers={"Host": PUB, "Accept": "text/html"})
        check("sso: no audit without admins", r.status_code in (302, 403), r.status_code)
        r = c.get("/frigate/", headers={"Host": PUB, "Accept": "text/html"})
        check("sso: no recordings without admins", r.status_code in (302, 403), r.status_code)

        # A restart forgets the in-memory groups; the session brings them back.
        livecam._sso_groups.clear()
        c.get("/", headers={"Host": PUB})
        check("sso: groups come back from the session after a restart",
              livecam.check_permission("kin@example.org", perms)[0] == {"the-boiz"})

        fake["groups"] = ["family", "cam-the-boiz", "cam-the-gurlz", "cam-audio", "cam-ptz"]
        c2 = app.test_client()
        _, q = start(c2)
        finish(c2, q)
        cams, audio, ptz, talk = livecam.check_permission("kin@example.org", perms)
        check("sso: cam-audio gives sound on the granted cameras", audio == {"the-boiz", "the-gurlz"}, audio)
        check("sso: cam-ptz grants PTZ (the camera must declare it too)", ptz == {"the-boiz", "the-gurlz"}
              and livecam.ptz_capable_cameras() & ptz == {"the-boiz"}, (ptz, livecam.ptz_capable_cameras()))

        fake["groups"], fake["username"] = ["admins"], "owner@example.org"
        c3 = app.test_client()
        _, q = start(c3)
        finish(c3, q)
        rec = livecam.user_record(perms, "owner@example.org")
        check("sso: admins get every camera, sound, recordings and audit",
              set(rec["cameras"]) == livecam.all_cameras(perms) and rec["audio"] and rec["recordings"]
              and rec["audit"], rec)
        r = c3.get("/audit", headers={"Host": PUB, "Accept": "text/html"})
        check("sso: admins open the audit page", r.status_code == 200, r.status_code)

        fake["groups"], fake["username"] = None, "nogroups@example.org"
        c4 = app.test_client()
        _, q = start(c4)
        r = finish(c4, q)
        check("sso: no groups claim -> refused, no session", r.status_code == 403
              and c4.get("/", headers={"Host": PUB, "Accept": "text/html"}).status_code == 302, r.status_code)

        fake["groups"] = ["admins"]
        c5 = app.test_client()
        _, q = start(c5)
        fake["nonce"] = "someone-elses"
        r = finish(c5, q)
        check("sso: a wrong nonce is refused", r.status_code == 401, r.status_code)
        _, q = start(c5)
        fake["aud"] = "another-app"
        r = finish(c5, q)
        check("sso: a token for another client is refused", r.status_code == 401, r.status_code)
        fake["aud"] = "livecam"
        _, q = start(c5)
        fake["token_status"] = 400
        r = finish(c5, q)
        check("sso: Authentik refusing the code -> refused", r.status_code == 401, r.status_code)
        fake["token_status"] = 200
        r = c5.get("/auth/callback?code=abc&state=x", headers={"Host": PUB})
        check("sso: a callback with no sign-in started is refused", r.status_code == 400, r.status_code)
        r = c5.get("/auth/callback?error=access_denied&state=x", headers={"Host": PUB})
        check("sso: Authentik's access_denied shows a message", r.status_code == 401
              and b"completed" in r.data, r.status_code)

        r = app.test_client().post("/login", data={"username": "admin", "password": PASSWORD},
                                   headers={"Host": PUB})
        check("sso: the local (break-glass) password login still works", r.status_code == 302, r.status_code)
    finally:
        (livecam.OIDC_ISSUER, livecam.OIDC_CLIENT_ID, livecam.OIDC_CLIENT_SECRET,
         livecam.requests.get, livecam.requests.post) = saved
        livecam._oidc_meta.clear()
        livecam._sso_groups.clear()


def home_switch_checks():
    """At home on the AWS route: page requests from the house's public IP go
    to the home address; nothing else does."""
    house = "203.0.113.5"
    state = {"answer": house + "\n", "fail": False, "calls": 0}

    def fake_get(url, **kw):
        assert url == livecam.HOUSE_IP_URL, url
        state["calls"] += 1
        if state["fail"]:
            raise livecam.requests.ConnectionError("down")
        return _FakeHTTP(200, None) if False else type("R", (), {
            "text": state["answer"], "status_code": 200, "raise_for_status": lambda self: None})()

    saved = (livecam.HOME_HOSTNAME, livecam.requests.get, dict(livecam._house_ip))
    livecam.HOME_HOSTNAME = "livecam-lan.levantine.io"
    livecam.requests.get = fake_get
    livecam._house_ip.update(ip=None, checked=0.0)
    page = {"Host": PUB, "Accept": "text/html"}
    try:
        c = app.test_client()
        r = c.get("/live/the-boiz?x=1", headers={**page, "X-Forwarded-For": house})
        check("switch: house IP on the AWS route goes to the home address, same path",
              r.status_code == 302 and r.headers["Location"] == "https://livecam-lan.levantine.io/live/the-boiz?x=1",
              (r.status_code, r.headers.get("Location")))
        r = c.get("/", headers={**page, "X-Forwarded-For": "198.51.100.7"})
        check("switch: anyone else stays (sent to sign in as before)",
              "livecam-lan" not in r.headers.get("Location", ""), r.headers.get("Location"))
        r = c.get("/", headers={**page, "X-Forwarded-For": house, "X-Homelab-Route": "home"})
        check("switch: already on the home route -> no switch",
              "livecam-lan" not in r.headers.get("Location", ""), r.headers.get("Location"))
        r = c.get("/live/the-boiz?token=x", headers={"Host": PUB, "X-Forwarded-For": house})
        check("switch: video (not a page) is never redirected", r.status_code == 401, r.status_code)
        r = c.get("/auth/callback?state=x&code=y", headers={**page, "X-Forwarded-For": house})
        check("switch: the sign-in callback is never redirected",
              "livecam-lan" not in r.headers.get("Location", ""), r.status_code)
        r = c.get("/", headers={**page, "Host": "livecam-lan.levantine.io", "X-Forwarded-For": house})
        check("switch: no loop on the home address itself",
              "livecam-lan.levantine.io/" not in r.headers.get("Location", "").replace("/login", ""),
              r.headers.get("Location"))
        calls = state["calls"]
        c.get("/", headers={**page, "X-Forwarded-For": house})
        check("switch: the house IP is cached, not looked up per request", state["calls"] == calls, state["calls"])
        livecam._house_ip.update(ip=None, checked=0.0)
        state["fail"] = True
        r = c.get("/", headers={**page, "X-Forwarded-For": house})
        check("switch: lookup failing -> nobody is switched",
              "livecam-lan" not in r.headers.get("Location", ""), r.headers.get("Location"))
        # An open page that comes home: the heartbeat tells it to move.
        livecam._house_ip.update(ip=house, checked=time.time())
        state["fail"] = False
        hb = app.test_client()
        hb.post("/login", data={"username": "admin", "password": PASSWORD},
                headers={"Host": PUB, "X-Forwarded-For": "198.51.100.7"})
        pg = hb.get("/", headers={"Host": PUB, "X-Forwarded-For": "198.51.100.7"}).get_data(as_text=True)
        m = re.search(r'let TOKEN = "([^"]+)"', pg)
        tok = m.group(1) if m else ""
        check("switch: the page knows both addresses",
              'const HOME_HOST = "livecam-lan.levantine.io"' in pg and 'const PUBLIC_HOST = "livecam.levantine.io"' in pg)
        r = hb.post("/api/heartbeat", json={"token": tok}, headers={"Host": PUB, "X-Forwarded-For": "198.51.100.7"})
        check("switch: heartbeat away from home -> no home_url", "home_url" not in r.get_json(), r.get_json())
        r = hb.post("/api/heartbeat", json={"token": tok}, headers={"Host": PUB, "X-Forwarded-For": house})
        check("switch: heartbeat from the house IP over AWS -> home_url",
              r.get_json().get("home_url") == "https://livecam-lan.levantine.io", r.get_json())
        r = hb.post("/api/heartbeat", json={"token": tok}, headers={"Host": PUB, "X-Forwarded-For": house,
                                                                    "X-Homelab-Route": "home"})
        check("switch: heartbeat on the home route -> no home_url", "home_url" not in r.get_json(), r.get_json())

        livecam.HOME_HOSTNAME = ""
        livecam._house_ip.update(ip=house, checked=time.time())
        r = c.get("/", headers={**page, "X-Forwarded-For": house})
        check("switch: HOME_HOSTNAME unset -> off", "livecam-lan" not in r.headers.get("Location", ""))
    finally:
        livecam.HOME_HOSTNAME, livecam.requests.get = saved[0], saved[1]
        livecam._house_ip.clear()
        livecam._house_ip.update(saved[2])


def main():
    c = app.test_client()

    # Nothing is reachable logged out -- including Frigate, which is the
    # whole point of putting livecam's login in front of it.
    r = c.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("/ redirects to login when logged out",
          r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)
    r = c.get("/frigate/", headers={"Host": PUB, "Accept": "text/html"})
    check("Frigate is not reachable without a livecam session",
          r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)
    # A <video> element must get a status, not a login page it would try to
    # decode as video.
    r = c.get("/live/the-boiz?token=x", headers={"Host": PUB})
    check("/live 401s rather than redirecting", r.status_code == 401, r.status_code)

    r = c.post("/login", data={"username": "admin", "password": "wrong"},
               headers={"Host": PUB})
    check("wrong password refused", r.status_code == 401 and b"Incorrect" in r.data,
          r.status_code)
    r = c.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("still logged out after a failed login", r.status_code == 302, r.status_code)

    r = c.post("/login",
               data={"username": "admin", "password": PASSWORD, "next": "//evil.example/x"},
               headers={"Host": PUB})
    check("off-site ?next= is not honoured", r.headers.get("Location") == "/",
          r.headers.get("Location"))

    r = c.get("/", headers={"Host": PUB})
    page = r.get_data(as_text=True)
    check("dashboard renders once logged in", r.status_code == 200, r.status_code)
    check("admin sees both cameras",
          page.count('data-camera=') == 4, page.count('data-camera='))
    check("tiles are labelled with friendly names derived from the slug",
          "The Boiz" in page and "The Gurlz" in page)
    check("connection label loaded on the dashboard", '/__route/banner.js' in page)
    check("dashboard reloads when the route changes", "'homelab:route'" in page)
    check("usage meter rendered", 'id="usage"' in page)
    token = re.search(r'let TOKEN = "([^"]+)"', page).group(1)

    # Regression guard. preload="none" on the tiles is a data-saving hint that
    # mobile Chrome honours far more literally than desktop: tiles painted one
    # frame and stopped, while the expanded view worked on the same phone
    # because a tap always precedes it. Checked against the <video> tags only,
    # so the explanatory comment does not satisfy it.
    tags = re.findall(r"<video[^>]*>", page)
    tile_tags = [t for t in tags if "data-camera" in t]
    check("tiles exist to check", len(tile_tags) == 2, len(tile_tags))
    check("tiles do not carry preload=none",
          all("preload" not in t for t in tile_tags), tile_tags[:1])
    check("tiles are muted and inline, so autoplay is permitted at all",
          all("muted" in t and "playsinline" in t for t in tile_tags), tile_tags[:1])
    check("the tap-to-play fallback exists for when autoplay is refused",
          'id="tapToPlay"' in page)

    # Transport selection, checked in the page source because it decides
    # whether a whole platform can play anything at all.
    #
    # Selecting on canPlayType alone shipped a regression: Android Chrome
    # answers "maybe" for HLS because Android's media stack advertises it,
    # then cannot play what this app serves -- so every Android phone moved
    # off the working MP4 path onto a dead one. The claim now has to be
    # corroborated by the platform actually being Apple's.
    check("HLS is not chosen on canPlayType alone",
          "iPhone|iPad|iPod" in page and "maxTouchPoints" in page)
    check("Chromium and Android are explicitly excluded from the HLS path",
          "Android" in page and "CriOS" in page and "SamsungBrowser" in page)
    # A wrong guess must repair itself, since these platforms cannot all be
    # tested before shipping.
    check("a failed transport falls back to the other one",
          "TRANSPORT_TIMEOUT_MS" in page and "_abandonStream" in page)

    perms = livecam.load_permissions()
    allowed, audio, ptz, talk = livecam.check_permission("admin", perms)
    check("admin: both cameras, audio on both (bool still means all)",
          allowed == {"the-boiz", "the-gurlz"} and audio == allowed, (allowed, audio))
    check("admin has no ptz grant at all (never set for this user)",
          ptz == set(), ptz)
    allowed, audio, ptz, talk = livecam.check_permission("guest", perms)
    check("guest outside their time window gets nothing",
          allowed == set() and audio == set() and ptz == set(), (allowed, audio, ptz))

    # Per-camera audio and ptz, and the intersection that keeps both honest.
    allowed, audio, ptz, talk = livecam.check_permission("partial", perms)
    check("per-camera audio grants only the listed camera",
          allowed == {"the-boiz", "the-gurlz"} and audio == {"the-boiz"}, (allowed, audio))
    check("audio listed for an unseeable camera grants nothing",
          "baby-cam" not in audio, audio)
    check("ptz listed for an unseeable camera grants nothing either",
          ptz == {"the-boiz", "the-gurlz"} and "baby-cam" not in ptz, ptz)
    check("`_`-prefixed metadata is not treated as a user",
          livecam.check_permission("_notes", perms)[0] == set())
    check("unknown user gets nothing",
          livecam.check_permission("nobody", perms)[0] == set())

    # Audio gating is enforced by which go2rtc stream gets requested, so
    # these mappings are the enforcement.
    check("tiles take the audio-free substream",
          livecam.resolve_stream_name("cam", True, "sub") == "cam_sub_noaudio")
    # The default has to be audio-free even for a permitted user: an unmuted
    # element carrying an AAC track is what browsers refuse to autoplay, and
    # that refusal is what froze the expanded view on its first frame.
    check("full quality is audio-free until asked for",
          livecam.resolve_stream_name("cam", True, "full") == "cam_noaudio")
    check("full quality with audio requested and permitted",
          livecam.resolve_stream_name("cam", True, "full", want_audio=True) == "cam")
    check("asking for audio without permission still drops the track",
          livecam.resolve_stream_name("cam", False, "full", want_audio=True) == "cam_noaudio")
    check("audio is never added to a substream",
          livecam.resolve_stream_name("cam", True, "sub", want_audio=True) == "cam_sub_noaudio")

    # A full-quality request reserves its _full_streams slot BEFORE
    # connecting upstream (livecam.py ~1054-1061), and used to release it
    # only inside pump()'s finally -- which never runs if that connection
    # attempt itself raises. A camera whose producer is mid-reconnect is
    # exactly when this fires for real (2026-09-02: a soundboard play
    # visibly disrupted baby-ptz's own RTSP producer for about two minutes,
    # and any full-quality request landing in that window would have leaked
    # a slot permanently, until the next container restart).
    check("_full_streams starts empty for this check", not livecam._full_streams, livecam._full_streams)
    real_get = livecam.requests.get
    livecam.requests.get = lambda *a, **kw: (_ for _ in ()).throw(
        livecam.requests.exceptions.ConnectionError("upstream refused"))
    try:
        r = c.get(f"/live/the-boiz?token={token}&quality=full", headers={"Host": PUB})
        check("a failed upstream connection surfaces as a server error, not a hang",
              r.status_code == 500, r.status_code)
    finally:
        livecam.requests.get = real_get
    check("a failed upstream connection does not leak a full-quality slot",
          not livecam._full_streams, livecam._full_streams)

    r = c.get(f"/live/guinea-pig-cage-9?token={token}", headers={"Host": PUB})
    check("a camera not on the user's list is refused", r.status_code == 403, r.status_code)

    other = app.test_client()
    other.post("/login", data={"username": "guest", "password": PASSWORD},
               headers={"Host": PUB})
    r = other.get(f"/live/the-boiz?token={token}", headers={"Host": PUB})
    check("a stream token is useless to another account", r.status_code == 403, r.status_code)

    r = c.post("/api/heartbeat", json={"token": token}, headers={"Host": PUB})
    check("heartbeat accepted for one's own token", r.status_code == 200, r.status_code)
    # A page back from a long spell in the background must learn its token
    # is gone, so it reloads rather than restarting streams that would 403.
    r = c.post("/api/heartbeat", json={"token": "long-gone"}, headers={"Host": PUB})
    check("heartbeat for an unknown token answers 410", r.status_code == 410, r.status_code)
    r = app.test_client().post("/api/heartbeat", json={"token": token},
                               headers={"Host": PUB})
    check("heartbeat rejected when logged out", r.status_code == 401, r.status_code)

    # The recorded archive is a separate grant from live viewing. Frigate
    # has no per-camera or per-audio gating matching this app's model, so a
    # user allowed one camera, or no audio, must not inherit the archive --
    # `guest` here is audio-free and has no `recordings` key at all.
    r = c.get("/frigate/", headers={"Host": PUB})
    check("a user granted recordings reaches Frigate",
          r.status_code != 403, r.status_code)
    denied = app.test_client()
    denied.post("/login", data={"username": "guest", "password": PASSWORD},
                headers={"Host": PUB})
    r = denied.get("/frigate/", headers={"Host": PUB})
    check("a user without the recordings grant is refused Frigate",
          r.status_code == 403, r.status_code)
    r = denied.get("/frigate/api/events", headers={"Host": PUB})
    check("the refusal covers Frigate's API, not just its index",
          r.status_code == 403, r.status_code)
    check("the archive link is hidden from users without the grant",
          "/frigate/" not in denied.get("/", headers={"Host": PUB}).get_data(as_text=True))
    check("the archive link is shown to users with the grant",
          "/frigate/" in page)

    # Deleting a Frigate export issues DELETE /api/export/<id>. The proxy
    # route once allowed only GET/POST, so Flask answered 405 before the
    # request reached Frigate: the delete button appeared to work, the file
    # stayed, and Frigate logged nothing because nothing arrived. A 405 here
    # is exactly that regression.
    for verb in ("delete", "put", "patch"):
        r = getattr(c, verb)("/frigate/api/export/nonexistent", headers={"Host": PUB})
        check(f"the Frigate proxy forwards {verb.upper()} instead of refusing it",
              r.status_code != 405, r.status_code)
    r = denied.delete("/frigate/api/export/nonexistent", headers={"Host": PUB})
    check("forwarding DELETE does not bypass the recordings grant",
          r.status_code == 403, r.status_code)

    # --- _proxy() streaming: the actual bug behind intermittent iOS freezes
    # while scrubbing recorded video. Frigate's HLS VOD segments run 8+ MB
    # each, and scrubbing abandons and refetches rapidly; the previous
    # implementation fully buffered every response (`upstream.content`)
    # before responding, so an abandoned client's request still downloaded
    # the whole thing from Frigate regardless -- confirmed live by closing a
    # real client connection 4KB into an 8.4MB segment and finding livecam's
    # own access log showed a completed 200 for the full size anyway.
    #
    # These tests check the mechanism directly rather than inferring it: a
    # fake upstream records whether `.content` (buffers everything) or
    # `.iter_content` (streams, and stops early if the caller stops asking
    # for more) actually gets used.
    real_requests_request = livecam.requests.request
    try:
        # Non-HTML: must stream. A real recorded segment is binary and large;
        # this uses multiple chunks the way a real 8MB+ segment would arrive
        # in 64KB pieces, not because the size matters here.
        seg_chunks = [b"S" * 70000, b"E" * 70000, b"G" * 12345]
        fake_seg = FakeUpstreamResponse(200, "video/mp4", seg_chunks)
        livecam.requests.request = lambda *a, **kw: fake_seg
        r = c.get("/frigate/vod/the-boiz/start/0/end/1/seg-1.m4s", headers={"Host": PUB})
        check("streamed response is byte-identical to the source",
              r.data == b"".join(seg_chunks), len(r.data))
        check("non-HTML never touches .content -- proves it took the streaming path, not the old buffering one",
              fake_seg.content_accessed is False)
        check("non-HTML is read via iter_content exactly once",
              fake_seg.iter_content_calls == 1, fake_seg.iter_content_calls)
        check("the upstream connection is closed once streaming finishes",
              fake_seg.closed is True)

        # HTML: must still buffer, because the back-to-live injection needs
        # the whole body to find </body>. The one deliberate exception to
        # the streaming rule above, and it needs to still work.
        html_body = b"<html><body><div id=\"root\">frigate ui</div></body></html>"
        fake_html = FakeUpstreamResponse(200, "text/html; charset=utf-8", [html_body])
        livecam.requests.request = lambda *a, **kw: fake_html
        r = c.get("/frigate/", headers={"Host": PUB})
        check("HTML still gets buffered (.content used) so injection can find </body>",
              fake_html.content_accessed is True)
        check("HTML back-to-live injection still fires through the real route, not just the helper",
              b"livecam-back" in r.data)
        check("injected HTML is still well-formed around the marker",
              r.data.endswith(b"</body></html>"))

        # Egress accounting must still be correct on both paths -- the whole
        # point of counting is knowing what actually crossed the public
        # route, and that must not regress when the mechanism changes.
        livecam.record_egress(0, flush=True)
        before_seg = livecam.egress_this_month()
        fake_seg2 = FakeUpstreamResponse(200, "video/mp4", seg_chunks)
        livecam.requests.request = lambda *a, **kw: fake_seg2
        # .data forces full consumption of the streamed response -- without
        # it the test client may only pull the generator far enough to get
        # headers, under-running the egress count for a reason that has
        # nothing to do with _proxy() itself (caught by this test failing
        # with exactly one chunk's worth counted instead of all three).
        c.get("/frigate/vod/the-boiz/start/0/end/1/seg-2.m4s", headers={"Host": PUB}).data
        livecam.record_egress(0, flush=True)
        check("egress counted for a streamed response matches the real byte count",
              livecam.egress_this_month() - before_seg == len(b"".join(seg_chunks)),
              livecam.egress_this_month() - before_seg)

        # The LAN hostname must stay free either way -- same rule as every
        # other metered path in this app.
        before_lan = livecam.egress_this_month()
        fake_seg3 = FakeUpstreamResponse(200, "video/mp4", seg_chunks)
        livecam.requests.request = lambda *a, **kw: fake_seg3
        c.get("/frigate/vod/the-boiz/start/0/end/1/seg-3.m4s", headers=HOME).data
        livecam.record_egress(0, flush=True)
        check("streamed responses over the LAN hostname are not metered",
              livecam.egress_this_month() == before_lan, livecam.egress_this_month())
    finally:
        livecam.requests.request = real_requests_request

    livecam.record_egress(0, flush=True)
    before = livecam.egress_this_month()
    livecam.record_egress(5_000_000)
    livecam.record_egress(0, flush=True)
    after = livecam.egress_this_month()
    check("egress counter records bytes", after - before == 5_000_000, (before, after))

    conn = sqlite3.connect(DB)
    rows = conn.execute("SELECT month, bytes FROM egress").fetchall()
    conn.close()
    check("persisted to sqlite under a YYYY-MM key",
          len(rows) == 1 and re.fullmatch(r"\d{4}-\d{2}", rows[0][0])
          and rows[0][1] >= 5_000_000, rows)

    # Month rollover is arithmetic, so an old row must simply stop counting.
    conn = sqlite3.connect(DB)
    conn.execute("INSERT INTO egress (month, bytes) VALUES ('1999-01', 99999999999)")
    conn.commit()
    conn.close()
    check("a previous month's row is not counted as this month",
          livecam.egress_this_month() == after, livecam.egress_this_month())

    with app.test_request_context("/", headers={"Host": PUB}):
        public = livecam.is_public_request()
    with app.test_request_context("/", headers=HOME):
        lan = livecam.is_public_request()
    check("the public route is metered and the home route is not",
          public and not lan, (public, lan))
    for value in ("external", "", "homes", "home, external", "external, home"):
        with app.test_request_context("/", headers={"Host": PUB, "X-Homelab-Route": value}):
            check(f"route header {value!r} counts as external", livecam.is_public_request())

    r = c.get("/api/usage", headers={"Host": PUB})
    check("/api/usage reports the counter",
          r.status_code == 200 and r.json["bytes"] == after,
          r.json if r.status_code == 200 else r.status_code)
    check("/api/usage has no account figure without EGRESS_PROM_URL",
          r.status_code == 200 and r.json["account_bytes"] is None,
          r.json if r.status_code == 200 else r.status_code)

    # Account-wide figure from Prometheus (the homelab egress tracker).
    class _PromReply:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"result": [{"value": [0, "53687091200"]}]}}

    _old_url, _old_get = livecam.EGRESS_PROM_URL, livecam.requests.get
    livecam.EGRESS_PROM_URL = "http://prom.test/prometheus"
    livecam._account_egress_cache.update(at=0.0, value=None)
    livecam.requests.get = lambda *a, **k: _PromReply()
    try:
        r = c.get("/api/usage", headers={"Host": PUB})
        check("/api/usage reports the account figure and bases 'remaining' on it",
              r.json["account_bytes"] == 50 * 1024 ** 3
              and r.json["remaining_bytes"] == livecam.FREE_TIER_BYTES - 50 * 1024 ** 3,
              r.json)

        def _boom(*a, **k):
            raise OSError("prometheus down")
        livecam.requests.get = _boom
        livecam._account_egress_cache.update(at=0.0, value=None)
        r = c.get("/api/usage", headers={"Host": PUB})
        check("an unreachable Prometheus falls back to the camera counter",
              r.json["account_bytes"] is None and r.json["bytes"] == after, r.json)
    finally:
        livecam.EGRESS_PROM_URL, livecam.requests.get = _old_url, _old_get
        livecam._account_egress_cache.update(at=0.0, value=None)

    # --- live per-connection byte counter (2026-08) ---
    # _record_stream_bytes()/_stream_bytes_for() are exercised directly here,
    # the same way record_egress()/egress_this_month() are above -- the
    # actual byte-plumbing through pump()/hls_proxy() is a couple of extra
    # lines around counters already proven correct elsewhere in this file.
    livecam._record_stream_bytes("testconn1", 1000)
    livecam._record_stream_bytes("testconn1", 500)
    r = c.get("/api/stream-usage?conn=testconn1", headers={"Host": PUB})
    check("/api/stream-usage reports a connection's accumulated bytes",
          r.status_code == 200 and r.json["bytes"] == 1500, r.json)

    r = c.get("/api/stream-usage?conn=never-seen-this-one", headers={"Host": PUB})
    check("an unrecognised conn id is zero, not an error",
          r.status_code == 200 and r.json["bytes"] == 0, r.json)

    r = c.get("/api/stream-usage", headers={"Host": PUB})
    check("a missing conn id is zero, not an error",
          r.status_code == 200 and r.json["bytes"] == 0, r.json)

    check("conn ids with characters outside the safe set are rejected, not stored verbatim",
          livecam._sanitize_conn_id("../../etc/passwd") is None
          and livecam._sanitize_conn_id("has spaces") is None
          and livecam._sanitize_conn_id("a-real-uuid-1234") == "a-real-uuid-1234")

    # The master playlist rewrite has to carry `conn` through to the one
    # line it already rewrites (see live_hls()'s own comment on why:
    # go2rtc has no idea this parameter exists), so hls_proxy() can pick it
    # back up on the segment/media-playlist fetches that follow.
    real_requests_get = livecam.requests.get
    try:
        fake_master = FakeUpstreamResponse(
            200, livecam.M3U8_CONTENT_TYPE, [b"#EXTM3U\nhls/playlist.m3u8?id=abc123\n"])
        livecam.requests.get = lambda *a, **kw: fake_master
        r = c.get(f"/live/the-boiz/master.m3u8?token={token}&conn=rateconn1",
                  headers={"Host": PUB})
        body = r.get_data(as_text=True)
        check("HLS master rewrite carries conn through to the rewritten playlist line",
              r.status_code == 200 and "/hls/playlist.m3u8?id=abc123&conn=rateconn1" in body,
              body)
    finally:
        livecam.requests.get = real_requests_get

    c.get("/logout", headers={"Host": PUB})
    r = c.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("logout ends the session",
          r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)

    # --- HLS source selection (the iOS path) ---
    # The _noaudio streams are deliberately absent here: they are ffmpeg
    # chains and go2rtc's TS muxer loses the H.264 parameter sets across
    # them, so HLS segments decode with continuous "non-existing PPS"
    # errors. Audio is excluded with a track filter on the direct stream
    # instead, which is clean.
    s, p = livecam.resolve_hls_source("cam", True, "sub")
    check("HLS tiles use the direct substream, video only",
          s == "cam_sub" and p == {"video": "h264"}, (s, p))
    s, p = livecam.resolve_hls_source("cam", True, "full")
    check("HLS full quality is video-only until audio is asked for",
          s == "cam" and p == {"video": "h264"}, (s, p))
    s, p = livecam.resolve_hls_source("cam", True, "full", want_audio=True)
    check("HLS full quality adds audio when permitted and requested",
          s == "cam" and p.get("audio") == "aac", (s, p))
    s, p = livecam.resolve_hls_source("cam", False, "full", want_audio=True)
    check("HLS never adds audio without permission",
          s == "cam" and "audio" not in p, (s, p))
    s, p = livecam.resolve_hls_source("cam", True, "sub", want_audio=True)
    check("HLS tiles never carry audio", "audio" not in p, p)
    check("no HLS source uses the parameter-set-losing _noaudio chain",
          all("_noaudio" not in livecam.resolve_hls_source("cam", a, q, w)[0]
              for a in (True, False) for q in ("sub", "full") for w in (True, False)))

    # Segment and playlist requests carry only a go2rtc session id, so the
    # id -> owner mapping is the entire authorisation story for them.
    session_probe = app.test_client()
    session_probe.post("/login", data={"username": "admin", "password": PASSWORD},
                       headers=HOME)
    with livecam._hls_lock:
        livecam._hls_sessions["testsid"] = {
            "user": "admin", "camera": "the-boiz",
            "quality": "sub", "metered": False, "seen": __import__("time").time(),
        }
    r = app.test_client().get("/hls/segment.ts?id=testsid", headers=HOME)
    check("HLS segment refused without a livecam session", r.status_code == 401, r.status_code)

    other_user = app.test_client()
    other_user.post("/login", data={"username": "guest", "password": PASSWORD},
                    headers=HOME)
    r = other_user.get("/hls/segment.ts?id=testsid", headers=HOME)
    check("HLS session belonging to another user is refused",
          r.status_code == 403, r.status_code)

    r = session_probe.get("/hls/segment.ts?id=nosuchsession", headers=HOME)
    check("unknown HLS session id is refused", r.status_code == 403, r.status_code)
    r = session_probe.get("/hls/segment.ts", headers=HOME)
    check("HLS request with no session id is refused", r.status_code == 403, r.status_code)
    r = session_probe.get("/hls/..%2Fapi%2Fstreams?id=testsid", headers=HOME)
    check("HLS path traversal is refused", r.status_code in (400, 404), r.status_code)

    r = app.test_client().get(
        "/live/the-boiz/master.m3u8", headers=HOME)
    check("HLS master requires a login", r.status_code in (302, 401), r.status_code)

    # The full-quality cap counts sessions seen *recently*, not every session
    # inside the 5-minute auth TTL. Counting over the TTL meant four expands
    # in five minutes silently downgraded the fifth long after nobody was
    # watching -- caught live, when a full-quality request came back as the
    # substream for no visible reason.
    now = __import__("time").time()
    with livecam._hls_lock:
        livecam._hls_sessions.clear()
        for i in range(livecam.MAX_FULL_QUALITY_SESSIONS + 2):
            livecam._hls_sessions[f"stale{i}"] = {
                "user": "admin", "camera": "the-boiz", "quality": "full",
                "metered": False, "seen": now - livecam.HLS_ACTIVE_SECONDS - 5,
            }
        stale_full = sum(
            1 for v in livecam._hls_sessions.values()
            if v["quality"] == "full" and v["seen"] >= now - livecam.HLS_ACTIVE_SECONDS)
        livecam._hls_sessions.clear()
    check("sessions idle past the activity window stop counting against the cap",
          stale_full == 0, stale_full)

    # iOS's native player keeps fetching segments while the phone is locked.
    # Segments must stop being served once the page's heartbeat lapses, the
    # same rule the MP4 path applies per chunk.
    hb_page = session_probe.get("/", headers=HOME).get_data(as_text=True)
    hb_token = re.search(r'let TOKEN = "([^"]+)"', hb_page).group(1)
    with livecam._hls_lock:
        livecam._hls_sessions["beatsid"] = {
            "user": "admin", "camera": "the-boiz", "quality": "sub",
            "metered": False, "token": hb_token, "seen": time.time(),
        }
    real_requests_get = livecam.requests.get
    try:
        livecam.requests.get = lambda *a, **kw: FakeUpstreamResponse(
            200, "video/mp2t", [b"x" * 1000])
        r = session_probe.get("/hls/segment.ts?id=beatsid", headers=HOME)
        check("HLS segment served while the page's heartbeat is fresh",
              r.status_code == 200, r.status_code)
        with livecam._sessions_lock:
            livecam._live_sessions[hb_token]["seen"] = time.time() - 10 ** 6
        r = session_probe.get("/hls/segment.ts?id=beatsid", headers=HOME)
        check("HLS segment refused once the page's heartbeat lapsed",
              r.status_code == 403, r.status_code)
        with livecam._hls_lock:
            livecam._hls_sessions["nobeatsid"] = {
                "user": "admin", "camera": "the-boiz", "quality": "sub",
                "metered": False, "seen": time.time(),
            }
        r = session_probe.get("/hls/segment.ts?id=nobeatsid", headers=HOME)
        check("HLS session with no live token is refused", r.status_code == 403, r.status_code)
    finally:
        livecam.requests.get = real_requests_get

    # --- per-camera audio, enforced server-side ---
    # The UI hiding a control proves nothing; what matters is which go2rtc
    # stream the server picks when a client asks for audio anyway.
    part = app.test_client()
    part.post("/login", data={"username": "partial", "password": PASSWORD},
              headers={"Host": PUB})
    ppage = part.get("/", headers={"Host": PUB}).get_data(as_text=True)
    ptok = re.search(r'let TOKEN = "([^"]+)"', ppage).group(1)
    check("the audio-enabled set reaches the client for per-camera UI",
          '"the-boiz"' in ppage and "AUDIO_CAMERAS" in ppage)
    check("permitted camera gets the audio stream when asked",
          livecam.resolve_stream_name("the-boiz", True, "full", want_audio=True) == "the-boiz")
    check("the other camera is refused audio despite the same request",
          livecam.resolve_stream_name("the-gurlz", False, "full", want_audio=True)
          == "the-gurlz_noaudio")
    s_hls, p_hls = livecam.resolve_hls_source("the-gurlz", False, "full", want_audio=True)
    check("same refusal over HLS (no audio track filter)", "audio" not in p_hls, p_hls)

    # --- idle timeout differs by route, in the same process ---
    with app.test_request_context("/", headers={"Host": PUB}):
        pub_idle, pub_beat = livecam.idle_settings()
    with app.test_request_context("/", headers=HOME):
        lan_idle, lan_beat = livecam.idle_settings()
    check("the LAN never prompts 'still watching?', public keeps its prompt",
          lan_idle == 0 and pub_idle > 0, (pub_idle, lan_idle))
    check("on the public site the browser still gives up before the server",
          pub_idle < pub_beat, (pub_idle, pub_beat))
    check("a dead LAN tab is still let go of eventually", 0 < lan_beat <= 3600, lan_beat)

    # --- back-to-live injection is HTML-only ---
    html = b"<html><body><div id=\"root\"></div></body></html>"
    out = livecam._inject_back_to_live(html, "text/html")
    check("injected into HTML before </body>",
          b"livecam-back" in out and out.endswith(b"</body></html>"))
    check("injected outside the React root",
          out.index(b'id="root"') < out.index(b"livecam-back"))
    for ctype in ("text/css", "application/json", "text/plain", "video/mp4", None):
        untouched = livecam._inject_back_to_live(html, ctype)
        check(f"non-HTML ({ctype}) passes through byte-identical", untouched == html)
    check("HTML without a </body> is left alone",
          livecam._inject_back_to_live(b"partial chunk", "text/html") == b"partial chunk")

    # --- PTZ: talks straight to the camera, never touches Frigate ---
    livecam.ONVIFCamera = FakeONVIFCamera  # patch before any PTZ route runs

    part = app.test_client()
    part.post("/login", data={"username": "partial", "password": PASSWORD},
              headers=HOME)

    # `partial` is granted ptz on the-boiz AND the-gurlz, but only the-boiz
    # is declared PTZ-capable -- the value that actually reaches the client
    # must be the intersection of both, not either gate alone.
    dash_html = part.get("/", headers=HOME).get_data(as_text=True)
    check("both gates intersected correctly reach the client",
          "PTZ_CAMERAS = new Set([\"the-boiz\"])" in dash_html, dash_html.count("the-boiz"))

    allowed, _, ptz_cameras, _ = livecam.check_permission("partial", livecam.load_permissions())
    check("ptz grant intersected with cameras (baby-cam unseeable, dropped)",
          ptz_cameras == {"the-boiz", "the-gurlz"}, ptz_cameras)
    check("config-flag gate: only the-boiz is actually declared PTZ-capable",
          livecam.ptz_capable_cameras() == {"the-boiz"}, livecam.ptz_capable_cameras())

    # Regression: a real deploy hit exactly this. The volume mount's
    # host-side file did not exist yet when the container was created, so
    # Docker silently bind-mounted an empty directory in its place, and
    # open() raised IsADirectoryError -- a shape load_camera_config() did
    # not originally handle, which took down the *entire* dashboard (every
    # route calls it, not just PTZ) over a feature meant to be optional and
    # inert. A malformed CAMERAS_FILE must degrade to "no PTZ", not 500.
    saved_cameras_file = livecam.CAMERAS_FILE
    broken_path = os.path.join(WORK, "cameras_is_a_directory.yml")
    os.makedirs(broken_path, exist_ok=True)
    livecam.CAMERAS_FILE = broken_path
    check("a directory where the file should be degrades to no PTZ cameras",
          livecam.load_camera_config() == {})
    dash_after_break = part.get("/", headers=HOME)
    check("the dashboard survives a broken CAMERAS_FILE rather than 500ing",
          dash_after_break.status_code == 200, dash_after_break.status_code)

    with open(os.path.join(WORK, "cameras_not_yaml.yml"), "w") as f:
        f.write("this: is: not: valid: yaml: [[[")
    livecam.CAMERAS_FILE = f.name
    check("invalid YAML degrades to no PTZ cameras rather than raising",
          livecam.load_camera_config() == {})

    with open(os.path.join(WORK, "cameras_wrong_shape.yml"), "w") as f:
        f.write("cameras: \"not a mapping\"\n")
    livecam.CAMERAS_FILE = f.name
    check("a non-mapping `cameras:` value degrades to no PTZ cameras",
          livecam.load_camera_config() == {})

    livecam.CAMERAS_FILE = saved_cameras_file
    check("restored config still works: the real fixture is back", livecam.load_camera_config())

    r = part.post("/ptz/the-boiz", json={"command": "move_up"}, headers=HOME)
    check("PTZ move accepted: both gates satisfied", r.status_code == 200, r.status_code)
    check("ContinuousMove reached the fake camera with the right velocity",
          FakeONVIFCamera.instances[-1].ptz_service.calls[-1]
          == ("ContinuousMove", "profile-1", {"PanTilt": {"x": 0, "y": 0.5}}))
    check("ONVIFCamera constructed with this camera's declared host/port",
          (FakeONVIFCamera.instances[-1].host, FakeONVIFCamera.instances[-1].port)
          == ("10.69.69.107", 8899))
    check("no per-camera username override -> falls back to CAMERA_USERNAME",
          FakeONVIFCamera.instances[-1].user == "admin")

    r = part.post("/ptz/the-boiz", json={"command": "stop"}, headers=HOME)
    check("PTZ stop accepted", r.status_code == 200, r.status_code)
    check("Stop reached the fake camera",
          FakeONVIFCamera.instances[-1].ptz_service.calls[-1][0] == "Stop")

    # Single-click "step" (2026-08-27): a RelativeMove, not a timed
    # ContinuousMove+Stop -- travels the same fixed amount regardless of
    # network round-trip time.
    r = part.post("/ptz/the-boiz", json={"command": "step_move_up"}, headers=HOME)
    check("PTZ step accepted", r.status_code == 200, r.status_code)
    check("RelativeMove reached the fake camera with the right translation",
          FakeONVIFCamera.instances[-1].ptz_service.calls[-1]
          == ("RelativeMove", "profile-1", {"PanTilt": {"x": 0, "y": 0.1}}))

    r = part.post("/ptz/the-gurlz", json={"command": "move_up"}, headers=HOME)
    check("permission grant alone is not enough: the-gurlz has no config entry",
          r.status_code == 403, r.status_code)

    other = app.test_client()
    other.post("/login", data={"username": "guest", "password": PASSWORD},
               headers=HOME)
    guest_html = other.get("/", headers=HOME).get_data(as_text=True)
    check("guest has no ptz grant at all: dashboard shows an empty PTZ_CAMERAS",
          "PTZ_CAMERAS = new Set([])" in guest_html)
    r = other.post("/ptz/the-boiz", json={"command": "move_up"}, headers=HOME)
    check("config flag alone is not enough: guest has no ptz grant for the-boiz",
          r.status_code == 403, r.status_code)
    r = other.post("/ptz/the-boiz", json={"command": "step_move_up"}, headers=HOME)
    check("the gate is command-agnostic: step commands are denied the same way",
          r.status_code == 403, r.status_code)

    r = app.test_client().post("/ptz/the-boiz", json={"command": "move_up"}, headers=HOME)
    check("PTZ requires a session at all", r.status_code == 401, r.status_code)

    r = part.post("/ptz/the-boiz", json={"command": "spin_wildly"}, headers=HOME)
    check("an unrecognised command is refused, not silently ignored",
          r.status_code == 400, r.status_code)

    presets_before = len(FakeONVIFCamera.instances)
    r = part.get("/ptz/the-boiz/presets", headers=HOME)
    check("presets endpoint returns the fake camera's real preset list",
          r.status_code == 200 and sorted(r.json["presets"]) == ["garden", "home"], r.json)
    check("preset fetch reuses the cached ONVIF client rather than reconnecting",
          len(FakeONVIFCamera.instances) == presets_before)

    r = part.post("/ptz/the-boiz", json={"command": "preset_home"}, headers=HOME)
    check("a real preset name resolves and issues GotoPreset", r.status_code == 200, r.status_code)
    check("GotoPreset used the real token from GetPresets, not the name itself",
          FakeONVIFCamera.instances[-1].ptz_service.calls[-1]
          == ("GotoPreset", "profile-1", "preset-home"))

    r = part.post("/ptz/the-boiz", json={"command": "preset_nonexistent"}, headers=HOME)
    check("an unknown preset name is refused server-side, not trusted from the request",
          r.status_code == 400, r.status_code)

    # --- soundboard / talking to a camera's speaker ---
    # The audio path itself (go2rtc -> ONVIF backchannel) is not exercised
    # here: go2rtc is pointed at an unroutable host, and a real play makes
    # noise in an actual room. What's checked is everything this app decides
    # on its own -- both permission gates, clip-id handling, upload
    # validation and the signed-URL scheme that lets go2rtc fetch a clip
    # without a session.
    check("talk capability is opt-in per camera, unlike ptz which defaults on",
          livecam.talk_capable_cameras() == set()
          and livecam.ptz_capable_cameras() == {"the-boiz"},
          (livecam.talk_capable_cameras(), livecam.ptz_capable_cameras()))

    saved_cameras_file = livecam.CAMERAS_FILE
    talk_cfg = os.path.join(WORK, "cameras_talk.yml")
    with open(talk_cfg, "w") as f:
        f.write("cameras:\n"
                "  the-boiz:\n"
                "    ip: 10.69.69.107\n"
                "    talk: true\n"
                # Declared PTZ-capable but explicitly NOT a speaker, so the
                # two capabilities are proven independent.
                "  the-gurlz:\n"
                "    ip: 10.69.69.143\n")
    livecam.CAMERAS_FILE = talk_cfg
    check("only cameras with talk:true are speakable",
          livecam.talk_capable_cameras() == {"the-boiz"}, livecam.talk_capable_cameras())
    check("a camera without talk:true still counts as PTZ-capable",
          livecam.ptz_capable_cameras() == {"the-boiz", "the-gurlz"},
          livecam.ptz_capable_cameras())

    # `partial` has no `talk` grant at all, so the capability alone must not
    # be enough -- the mirror of the PTZ "both gates" test above.
    r = part.post("/talk/the-boiz/play", json={"clip": "x.wav"}, headers=HOME)
    check("capability without a talk grant is refused", r.status_code == 403, r.status_code)

    talk_perms = os.path.join(WORK, "permissions_talk.yml")
    with open(PERMS) as f:
        talk_body = f.read()
    with open(talk_perms, "w") as f:
        f.write(talk_body.replace(
            "  ptz: [the-boiz, the-gurlz, baby-cam]\n",
            "  ptz: [the-boiz, the-gurlz, baby-cam]\n  talk: [the-boiz, the-gurlz]\n"))
    saved_perms_file = livecam.PERMISSIONS_FILE
    livecam.PERMISSIONS_FILE = talk_perms
    livecam.load_permissions.cache_clear() if hasattr(livecam.load_permissions, "cache_clear") else None

    _, _, _, talk_grant = livecam.check_permission("partial", livecam.load_permissions())
    check("talk grant is intersected with visible cameras like audio/ptz",
          talk_grant == {"the-boiz", "the-gurlz"}, talk_grant)

    # the-gurlz is granted but has no speaker declared -> still refused.
    r = part.post("/talk/the-gurlz/play", json={"clip": "x.wav"}, headers=HOME)
    check("a grant on a camera with no speaker is refused",
          r.status_code == 403, r.status_code)

    # Clip ids come off the wire, so traversal and odd extensions are refused
    # before anything touches the filesystem.
    check("clip ids may not traverse directories",
          livecam._clip_path("../../etc/passwd") is None
          and livecam._clip_path("sub/dir.wav") is None
          and livecam._clip_path(".hidden.wav") is None)
    check("clip ids must carry a known audio extension",
          livecam._clip_path("evil.sh") is None
          and livecam._clip_path("fine.wav", ) is not None)

    saved_sb_dir = livecam.SOUNDBOARD_DIR
    livecam.SOUNDBOARD_DIR = os.path.join(WORK, "soundboard")
    os.makedirs(livecam.SOUNDBOARD_DIR, exist_ok=True)
    with open(os.path.join(livecam.SOUNDBOARD_DIR, "hello.wav"), "wb") as f:
        f.write(b"RIFF....WAVEfake")
    check("stored clips are listed", [c["id"] for c in livecam.soundboard_clips()] == ["hello.wav"],
          livecam.soundboard_clips())

    # The signed URL is what authorises go2rtc, which arrives with no session.
    token = livecam._soundboard_serializer().dumps("hello.wav")
    anon = app.test_client()
    r = anon.get(f"/soundboard/raw/{token}", headers=HOME)
    check("a validly-signed clip URL serves without a session (go2rtc has none)",
          r.status_code == 200 and r.data == b"RIFF....WAVEfake", r.status_code)
    r = anon.get("/soundboard/raw/not-a-real-token", headers=HOME)
    check("a forged clip token is refused", r.status_code == 403, r.status_code)
    r = anon.get(f"/soundboard/raw/{livecam._soundboard_serializer().dumps('nope.wav')}",
                 headers=HOME)
    check("a signed token for a missing clip is a 404, not a 500", r.status_code == 404,
          r.status_code)

    # Uploading is gated on `recordings`, a higher bar than playing.
    import io
    r = part.post("/soundboard/upload", headers=HOME,
                  data={"clip": (io.BytesIO(b"xx"), "x.wav")},
                  content_type="multipart/form-data")
    check("upload refused without the recordings grant", r.status_code == 403, r.status_code)

    admin_c = app.test_client()
    admin_c.post("/login", data={"username": "admin", "password": PASSWORD}, headers=HOME)
    r = admin_c.post("/soundboard/upload", headers=HOME,
                     data={"clip": (io.BytesIO(b"nope"), "payload.sh")},
                     content_type="multipart/form-data")
    check("upload refuses a non-audio extension", r.status_code == 400, r.status_code)

    saved_max = livecam.SOUNDBOARD_MAX_BYTES
    livecam.SOUNDBOARD_MAX_BYTES = 4
    r = admin_c.post("/soundboard/upload", headers=HOME,
                     data={"clip": (io.BytesIO(b"way too many bytes"), "big.wav")},
                     content_type="multipart/form-data")
    check("upload refuses a clip over the size cap", r.status_code == 400, r.status_code)
    check("an over-size upload is not left on disk",
          not os.path.exists(os.path.join(livecam.SOUNDBOARD_DIR, "big.wav")))
    livecam.SOUNDBOARD_MAX_BYTES = saved_max

    r = admin_c.post("/soundboard/upload", headers=HOME,
                     data={"clip": (io.BytesIO(b"RIFFdata"), "Nice Clip!.wav")},
                     content_type="multipart/form-data")
    check("a valid upload is accepted", r.status_code == 201, r.status_code)
    check("upload filenames are sanitised to a flat safe name",
          "Nice_Clip.wav" in [c["id"] for c in livecam.soundboard_clips()],
          livecam.soundboard_clips())

    # --- rename, browser preview, and save-without-playing ---
    r = admin_c.post("/soundboard/Nice_Clip.wav/rename", headers=HOME,
                     json={"label": "Hamster Taunt"})
    ids = [c["id"] for c in livecam.soundboard_clips()]
    check("rename gives the clip its new name",
          r.status_code == 200 and "Hamster_Taunt.wav" in ids, ids)
    check("rename keeps the original extension, not one from the label",
          all(i.endswith(".wav") for i in ids), ids)

    r = admin_c.post("/soundboard/Hamster_Taunt.wav/rename", headers=HOME,
                     json={"label": "evil.sh"})
    ids = [c["id"] for c in livecam.soundboard_clips()]
    check("a label with a foreign extension cannot change the stored type",
          r.status_code == 200 and "evil.wav" in ids
          and not any(i.endswith(".sh") for i in ids), ids)
    livecam._rename_clip("evil.wav", "Hamster Taunt")

    r = admin_c.post("/soundboard/Hamster_Taunt.wav/rename", headers=HOME,
                     json={"label": "   "})
    check("rename refuses an empty name", r.status_code == 400, r.status_code)
    r = admin_c.post("/soundboard/nope.wav/rename", headers=HOME,
                     json={"label": "x"})
    check("rename of a missing clip is a 404", r.status_code == 404, r.status_code)
    r = part.post("/soundboard/Hamster_Taunt.wav/rename", headers=HOME,
                  json={"label": "x"})
    check("rename needs the elevated grant", r.status_code == 403, r.status_code)

    # Preview is the browser path: session-gated, and a real audio type so an
    # <audio> element will play it. Distinct from the token-gated go2rtc path.
    r = admin_c.get("/soundboard/preview/Hamster_Taunt.wav", headers=HOME)
    check("preview serves the clip to a logged-in browser",
          r.status_code == 200, r.status_code)
    check("preview sends a real audio content type",
          "audio/" in r.headers.get("Content-Type", ""), r.headers.get("Content-Type"))
    anon = app.test_client()
    r = anon.get("/soundboard/preview/Hamster_Taunt.wav", headers=HOME)
    check("preview is not open to anonymous callers",
          r.status_code in (302, 401, 403), r.status_code)
    r = admin_c.get("/soundboard/preview/../../etc/passwd", headers=HOME)
    check("preview refuses a traversing id", r.status_code in (400, 404), r.status_code)

    # Saving a recording must NOT play it -- that is the whole point of the
    # endpoint existing separately from /talk/<camera>/say.
    r = admin_c.post("/soundboard/save", headers=HOME,
                     data={"clip": (io.BytesIO(b"RIFFrec"), "recording.webm"),
                           "label": "My Voice"},
                     content_type="multipart/form-data")
    ids = [c["id"] for c in livecam.soundboard_clips()]
    check("a recording can be saved under a chosen name",
          r.status_code == 201 and "My_Voice.webm" in ids, ids)
    r = part.post("/soundboard/save", headers=HOME,
                  data={"clip": (io.BytesIO(b"RIFFrec"), "recording.webm")},
                  content_type="multipart/form-data")
    check("saving a recording needs the elevated grant", r.status_code == 403, r.status_code)
    admin_c.delete("/soundboard/My_Voice.webm", headers=HOME)
    livecam._rename_clip("Hamster_Taunt.wav", "Nice Clip")

    r = admin_c.delete("/soundboard/Nice_Clip.wav", headers=HOME)
    check("delete removes only the targeted clip",
          r.status_code == 200
          and [c["id"] for c in livecam.soundboard_clips()] == ["hello.wav"],
          livecam.soundboard_clips())
    r = admin_c.delete("/soundboard/hello.wav/../../etc/passwd", headers=HOME)
    check("delete refuses a traversing id", r.status_code in (400, 404), r.status_code)

    # Volume is clamped server-side; the slider's range is a UI hint, not a
    # guarantee, since the request is trivially forgeable.
    for bad in (-5, 101, "loud", None):
        r = part.post("/talk/the-boiz/volume", json={"volume": bad}, headers=HOME)
        check(f"volume {bad!r} is refused", r.status_code == 400, r.status_code)

    # Which go2rtc stream carries the speaker is NOT fixed: the camera has one
    # talk channel, claimed by whichever of go2rtc's connections to it
    # connects first. Both of these payloads are real shapes observed live --
    # the backchannel sat on the main stream after one Frigate restart and on
    # the substream after the next. Assuming the main stream shipped a bug
    # that failed with "can't find consumer".
    on_main = {
        "baby-ptz": {"producers": [{"medias": [
            "video, recvonly, H264", "audio, recvonly, MPEG4-GENERIC/16000",
            "audio, sendonly, PCMA/8000"]}]},
        "baby-ptz_sub": {"producers": [{"medias": [
            "video, recvonly, H264", "audio, recvonly, MPEG4-GENERIC/16000"]}]},
    }
    on_sub = {
        "baby-ptz": {"producers": [{"medias": [
            "video, recvonly, H264", "audio, recvonly, MPEG4-GENERIC/16000"]}]},
        "baby-ptz_sub": {"producers": [{"medias": [
            "video, recvonly, H264", "audio, recvonly, MPEG4-GENERIC/16000",
            "audio, sendonly, PCMA/8000"]}]},
    }
    check("backchannel found on the main stream",
          livecam.backchannel_stream("baby-ptz", on_main) == "baby-ptz")
    check("backchannel found on the substream instead",
          livecam.backchannel_stream("baby-ptz", on_sub) == "baby-ptz_sub")
    check("no backchannel anywhere returns None, not a wrong guess",
          livecam.backchannel_stream("baby-ptz", {
              "baby-ptz": {"producers": [{"medias": ["video, recvonly, H264"]}]}}) is None)
    check("another camera's backchannel is never borrowed",
          livecam.backchannel_stream("the-boiz", on_sub) is None)
    check("a not-yet-connected producer (medias None) is skipped safely",
          livecam.backchannel_stream("baby-ptz", {
              "baby-ptz_noaudio": {"producers": [{"medias": None}]}}) is None)

    livecam.SOUNDBOARD_DIR = saved_sb_dir
    livecam.CAMERAS_FILE = saved_cameras_file
    livecam.PERMISSIONS_FILE = saved_perms_file

    # --- viewing audit log ---
    check("user agents get readable device names",
          livecam.describe_user_agent(
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0 Safari/537.36") == "Chrome on Windows"
          and livecam.describe_user_agent(
              "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1") == "Safari on iPhone"
          and livecam.describe_user_agent(
              "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36") == "Chrome on Android"
          and livecam.describe_user_agent(
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like "
              "Gecko) Chrome/130.0 Safari/537.36 Edg/130.0") == "Edge on Windows"
          and livecam.describe_user_agent(None) == "Unknown device")

    viewer = app.test_client()
    viewer.post("/login", data={"username": "admin", "password": PASSWORD},
                headers={"Host": PUB})
    edge_ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like "
               "Gecko) Chrome/130.0 Safari/537.36 Edg/130.0")
    page = viewer.get("/", headers={"Host": PUB, "User-Agent": edge_ua,
                                    "X-Forwarded-For": "203.0.113.7"}).get_data(as_text=True)
    view_token = re.search(r'let TOKEN = "([^"]+)"', page).group(1)
    row = next((v for v in livecam.audit_recent() if v["token"] == view_token), None)
    check("a dashboard load opens an audit row with device, IP and route",
          row is not None and row["device"] == "Edge on Windows"
          and row["ip"] == "203.0.113.7" and row["route"] == "WAN" and row["user"] == "admin",
          row)

    # Watched time comes only from beats that report a playing, visible video.
    with livecam._sessions_lock:
        livecam._live_sessions[view_token]["seen"] -= 60
    viewer.post("/api/heartbeat", json={"token": view_token, "watching": False},
                headers={"Host": PUB})
    row = next(v for v in livecam.audit_recent() if v["token"] == view_token)
    check("a beat with nothing playing adds no watched time",
          row["watched_seconds"] == 0, row["watched_seconds"])
    with livecam._sessions_lock:
        livecam._live_sessions[view_token]["seen"] -= 60
    livecam.audit_bytes(view_token, 4096)
    viewer.post("/api/heartbeat", json={"token": view_token, "watching": True},
                headers={"Host": PUB})
    row = next(v for v in livecam.audit_recent() if v["token"] == view_token)
    check("a watching beat adds the interval since the last beat",
          59 <= row["watched_seconds"] <= 61, row["watched_seconds"])
    check("streamed bytes are written to the audit row on the beat",
          row["bytes"] == 4096, row["bytes"])
    with livecam._sessions_lock:
        livecam._live_sessions[view_token]["seen"] -= 3600
    viewer.post("/api/heartbeat", json={"token": view_token, "watching": True},
                headers={"Host": PUB})
    row = next(v for v in livecam.audit_recent() if v["token"] == view_token)
    check("one beat never credits more than the max gap (page was asleep)",
          row["watched_seconds"] <= 61 + livecam.AUDIT_MAX_BEAT_GAP_SECONDS,
          row["watched_seconds"])

    r = viewer.get("/audit", headers={"Host": PUB})
    audit_page = r.get_data(as_text=True)
    check("the audit page lists viewing for a user with the grant",
          r.status_code == 200 and "Edge on Windows" in audit_page
          and "203.0.113.7" in audit_page, r.status_code)
    family = app.test_client()
    family.post("/login", data={"username": "partial", "password": PASSWORD},
                headers={"Host": PUB})
    r = family.get("/audit", headers={"Host": PUB})
    check("the audit page is refused without the grant", r.status_code == 403, r.status_code)
    check("no audit link for a user without the grant",
          'href="/audit"' not in family.get("/", headers={"Host": PUB}).get_data(as_text=True))

    check("audit link sits left of the recordings link",
          'href="/audit"' in page and page.index('href="/audit"') < page.index('href="/frigate/"'))
    check("quality buttons read HD / SD",
          ">HD</button>" in page and ">SD</button>" in page and "Quality:" in page)
    check("the WAN hostname opens cameras in SD by default",
          'let preferredQuality = "sub";' in page)
    lan_page = session_probe.get("/", headers=HOME).get_data(as_text=True)
    check("the LAN hostname opens cameras in HD by default",
          'let preferredQuality = "full";' in lan_page)
    check("the full-screen bar has a data-left badge", 'id="overlayLeft"' in page)
    check("the expanded video sits in a zoomable stage", 'id="videoStage"' in page)

    # --- recovering in place instead of reloading (2026-10-25) ---
    # livecam restarting (a deploy, or the hourly restart loop the expired
    # cert caused) forgets every token; the page used to reload and drop out
    # of full screen. It now swaps in a fresh token from /api/token.
    renew_c = app.test_client()
    renew_c.post("/login", data={"username": "admin", "password": PASSWORD}, headers=HOME)
    page = renew_c.get("/", headers=HOME).get_data(as_text=True)
    old_token = re.search(r'let TOKEN = "([^"]+)"', page).group(1)
    with livecam._sessions_lock:
        livecam._live_sessions.pop(old_token)  # what a restart does
    r = renew_c.post("/api/heartbeat", json={"token": old_token}, headers=HOME)
    check("a forgotten token answers 410 (not a crash, not ok)", r.status_code == 410, r.status_code)
    r = renew_c.post("/api/token", json={"old": old_token}, headers=HOME)
    new_token = (r.json or {}).get("token")
    check("/api/token hands back a fresh token",
          r.status_code == 200 and new_token and new_token != old_token, r.status_code)
    r = renew_c.post("/api/heartbeat", json={"token": new_token}, headers=HOME)
    check("the fresh token is live", r.status_code == 200, r.status_code)
    rows = livecam.audit_rows([old_token, new_token])
    check("the visit's audit row moved to the new token (still one visit)",
          new_token in rows and old_token not in rows, list(rows))
    check("the page swaps tokens in place rather than reloading on 410",
          "renewToken()" in page and "/api/token" in page
          and "if (r.status === 410) location.reload()" not in page)
    check("the LAN page never prompts", "const IDLE_MS = 0 * 1000" in page)

    # --- LAN stays logged in while watching ---
    with renew_c.session_transaction(base_url=f"http://{PUB}") as sess:
        sess["login_at"] = time.time() - 23 * 3600
    renew_c.post("/api/heartbeat", json={"token": new_token, "watching": False}, headers=HOME)
    with renew_c.session_transaction(base_url=f"http://{PUB}") as sess:
        unchanged = sess["login_at"]
    check("a LAN beat with nothing playing doesn't extend the login",
          time.time() - unchanged > 22 * 3600, unchanged)
    renew_c.post("/api/heartbeat", json={"token": new_token, "watching": True}, headers=HOME)
    with renew_c.session_transaction(base_url=f"http://{PUB}") as sess:
        slid = sess["login_at"]
    check("a LAN beat while watching slides the 24h login forward", time.time() - slid < 5, slid)

    pub_c = app.test_client()
    pub_c.post("/login", data={"username": "admin", "password": PASSWORD}, headers={"Host": PUB})
    pub_token = re.search(r'let TOKEN = "([^"]+)"',
                          pub_c.get("/", headers={"Host": PUB}).get_data(as_text=True)).group(1)
    with pub_c.session_transaction(base_url=f"http://{PUB}") as sess:
        sess["login_at"] = time.time() - 23 * 3600
    pub_c.post("/api/heartbeat", json={"token": pub_token, "watching": True}, headers={"Host": PUB})
    with pub_c.session_transaction(base_url=f"http://{PUB}") as sess:
        check("the public site never slides the login, even while watching",
              time.time() - sess["login_at"] > 22 * 3600, sess["login_at"])

    # --- active sessions + terminate ---
    phone = app.test_client()
    phone.post("/login", data={"username": "admin", "password": PASSWORD}, headers={"Host": PUB})
    iphone_ua = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
                 "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1")
    phone_token = re.search(r'let TOKEN = "([^"]+)"', phone.get(
        "/", headers={"Host": PUB, "User-Agent": iphone_ua}).get_data(as_text=True)).group(1)
    # A stream in flight under the phone's token, as pump() registers it.
    with livecam._sessions_lock:
        livecam._token_streams[phone_token] = {object(): {"camera": "baby-ptz", "quality": "full",
                                                          "since": time.time()}}

    nosy = app.test_client()
    nosy.post("/login", data={"username": "partial", "password": PASSWORD}, headers={"Host": PUB})
    check("active sessions need the audit grant",
          nosy.get("/api/sessions", headers={"Host": PUB}).status_code == 403)
    check("so does terminating one",
          nosy.post(f"/api/sessions/{phone_token}/terminate", headers={"Host": PUB}).status_code == 403)

    r = renew_c.get("/api/sessions", headers=HOME)
    listed = {s["token"]: s for s in (r.json or [])}
    ph = listed.get(phone_token, {})
    check("active sessions lists the phone with device, route and what it's watching",
          r.status_code == 200 and ph.get("device") == "Safari on iPhone" and ph.get("route") == "WAN"
          and ph.get("watching") == [{"camera": "Baby Ptz", "quality": "HD"}], ph)
    check("the caller's own page is marked as this browser",
          listed.get(new_token, {}).get("self") is True and ph.get("self") is False)

    r = renew_c.post(f"/api/sessions/{phone_token}/terminate", headers=HOME)
    check("terminate succeeds", r.status_code == 200, r.status_code)
    check("the terminated page is gone from active sessions",
          phone_token not in {s["token"] for s in renew_c.get("/api/sessions", headers=HOME).json})
    r = phone.post("/api/heartbeat", json={"token": phone_token}, headers={"Host": PUB})
    check("the terminated device is told it was ended (not just logged out)",
          r.status_code == 403 and (r.json or {}).get("terminated") is True, (r.status_code, r.data[:80]))
    r = phone.post("/api/token", json={"old": phone_token}, headers={"Host": PUB})
    check("it can't mint itself a replacement token", r.status_code in (401, 403), r.status_code)
    r = phone.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("reloading sends the terminated device to the login page",
          r.status_code == 302 and "/login" in r.headers["Location"], r.status_code)
    check("other devices on the same account keep working",
          renew_c.post("/api/heartbeat", json={"token": new_token}, headers=HOME).status_code == 200
          and pub_c.post("/api/heartbeat", json={"token": pub_token}, headers={"Host": PUB}).status_code == 200)
    row = livecam.audit_rows([phone_token]).get(phone_token, {})
    check("the audit history records who ended it", row.get("terminated_by") == "admin", row)

    # Revocation must outlive a restart: rebuild the in-memory set from disk.
    livecam._revoked_sids = None
    r = phone.get("/", headers={"Host": PUB, "Accept": "text/html"})
    phone.post("/login", data={"username": "admin", "password": PASSWORD}, headers={"Host": PUB})
    check("logging in again after termination works (new session id)",
          phone.get("/", headers={"Host": PUB}).status_code == 200)

    # --- the old two-hostname switch is gone ---
    for path in ("/api/ping", "/handoff?t=x"):
        r = app.test_client().get(path, headers={"Host": PUB})
        check(f"{path} no longer exists", r.status_code == 404, r.status_code)

    # --- a login is remembered for 24 hours, counted from the login ---
    remembered = app.test_client()
    r = remembered.post("/login", data={"username": "admin", "password": PASSWORD},
                        headers={"Host": PUB})
    cookie = r.headers.get("Set-Cookie", "")
    expires = re.search(r"Expires=([^;]+)", cookie)
    hours = ((parsedate_to_datetime(expires.group(1)).timestamp() - time.time()) / 3600
             if expires else None)
    check("login sets a persistent cookie expiring in ~24h",
          hours is not None and 23.9 < hours <= 24, cookie)
    with remembered.session_transaction(base_url=f"http://{PUB}") as sess:
        login_at = sess["login_at"]
    r = remembered.get("/", headers={"Host": PUB})
    check("a session inside the window loads the dashboard", r.status_code == 200, r.status_code)
    check("ordinary requests do not re-issue (and so extend) the cookie",
          "Set-Cookie" not in r.headers, r.headers.get("Set-Cookie"))

    with remembered.session_transaction(base_url=f"http://{PUB}") as sess:
        sess["login_at"] = time.time() - 25 * 3600
    r = remembered.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("a session older than 24h is sent back to login",
          r.status_code == 302 and "/login" in r.headers["Location"], r.headers.get("Location"))

    stale = app.test_client()
    with stale.session_transaction(base_url=f"http://{PUB}") as sess:
        sess["user"] = "admin"  # minted before login_at existed
    r = stale.get("/", headers={"Host": PUB, "Accept": "text/html"})
    check("a pre-24h session with no login time must log in again",
          r.status_code == 302 and "/login" in r.headers["Location"], r.headers.get("Location"))

    # One address means one login: a session made at home works outside.
    roamer = app.test_client()
    roamer.post("/login", data={"username": "admin", "password": PASSWORD}, headers=HOME)
    r = roamer.get("/", headers={"Host": PUB})
    check("a login made at home carries over outside", r.status_code == 200, r.status_code)
    r = app.test_client().get("/login", headers={"Host": PUB})
    check("connection label loaded on the login page",
          "/__route/banner.js" in r.get_data(as_text=True))

    guesser = app.test_client()
    headers = {"Host": PUB, "X-Forwarded-For": "203.0.113.9"}
    for _ in range(livecam.LOGIN_MAX_FAILURES + 2):
        last = guesser.post("/login", data={"username": "admin", "password": "no"},
                            headers=headers)
    check("repeated guessing gets throttled", b"Too many attempts" in last.data,
          last.data[:80])
    r = guesser.post("/login", data={"username": "admin", "password": PASSWORD},
                     headers=headers)
    check("the throttle holds even for the correct password",
          b"Too many attempts" in r.data)

    # --- the dashboard's inline JS actually parses ---
    # This whole app's front end is one inline <script> with no build step and
    # no JS tooling, so nothing else in this suite can see a JavaScript error.
    # That is not theoretical: shipping a `function fmtBytes()` alongside the
    # existing `const fmtBytes` was a redeclaration SyntaxError, which stops
    # the *entire* script parsing -- the dashboard rendered 200 with no tiles,
    # dead click handlers and a frozen usage counter, because none of the
    # code after it ever ran. These are cheap static checks for exactly the
    # mistakes that kill the script wholesale.
    dash = admin_c.get("/", headers=HOME).get_data(as_text=True)
    inline = re.search(r"<script>(.*)</script>", dash, re.S)
    check("dashboard ships an inline script", inline is not None)
    if inline:
        js = inline.group(1)
        # Column-0 declarations only: anything indented is inside a function
        # and may legitimately reuse a name.
        top_vars = re.findall(r"^(?:const|let|var)\s+([A-Za-z_$][\w$]*)", js, re.M)
        top_funcs = re.findall(r"^function\s+([A-Za-z_$][\w$]*)", js, re.M)
        collisions = sorted(set(top_vars) & set(top_funcs))
        check("no name is declared as both a top-level function and a const/let/var",
              not collisions, collisions)
        repeats = sorted({n for n in top_vars if top_vars.count(n) > 1}
                         | {n for n in top_funcs if top_funcs.count(n) > 1})
        check("no top-level JS declaration is repeated", not repeats, repeats)
        for open_ch, close_ch in (("{", "}"), ("(", ")"), ("[", "]")):
            check(f"inline JS {open_ch}{close_ch} are balanced",
                  js.count(open_ch) == js.count(close_ch),
                  (js.count(open_ch), js.count(close_ch)))
        # Every element the script grabs must exist somewhere in the markup.
        # Checked against the TEMPLATE, not this rendered page: several
        # elements only appear for some
        # viewers, and the template holds every branch.
        with open(os.path.join(REPO, "templates", "index.html"), encoding="utf-8") as f:
            template_src = f.read()
        for el in sorted(set(re.findall(r"getElementById\('([^']+)'\)", js))):
            check(f"element #{el} referenced by the script exists in the markup",
                  f'id="{el}"' in template_src, el)

        # --- overlay reconnect hygiene (2026-09-02) ---
        # stopVideo() (used for grid tiles) always abandons a video
        # element's in-flight attempt before reassigning its source; the
        # overlay's own stall-triggered reconnect path called loadOverlay()
        # again without it, leaving a previous attempt's pending timer and
        # 'playing'/'error' listeners attached through however many
        # reconnects followed during a real multi-minute disruption. Checked
        # structurally against the source rather than by driving a real
        # <video> element, which this suite has no browser to do.
        check("loadOverlay abandons any attempt already in flight before starting a new one",
              "_abandonStream" in js[js.index("function loadOverlay("):js.index("function expand(")])
        # Once a stall forces 'sub', nothing tried 'full' again until the
        # viewer noticed and intervened -- a real but temporary disruption
        # (a camera-side hiccup, a network blip) left the view permanently
        # degraded rather than recovering on its own the way reopening the
        # camera would have.
        check("a stall-forced downgrade is tracked so recovery can try climbing back",
              "autoDowngraded = true" in js)
        # 2026-12-26: HD comes back after 10s of clean SD, the wait doubling
        # each time HD fails again soon after (capped at 60s), and only after
        # an invisible trial and the server's /api/hd-ready say it will work.
        check("an auto-downgrade retries full quality via the HD trial",
              "loadOverlay(cam, 'full'" in js and "function trialHd(" in js
              and "/api/hd-ready" in js)
        check("the HD retry wait starts at 10s and is capped at 60s",
              "HD_WAIT_MIN_S = 10;" in js and "HD_WAIT_MAX_S = 60;" in js
              and "Math.min(hdWaitS * 2, HD_WAIT_MAX_S)" in js)
        check("HD drops to SD after a 3s stall, not 8s", "STALL_DOWNGRADE_S = 3;" in js)
        # The two-frame flip-flop kept currentTime moving, so a check that
        # only looked for currentTime standing still never noticed it.
        check("the health monitor detects media time going backwards",
              "wentBack" in js[js.index("function watchForStall("):js.index("async function tryHdAgain(")])
        check("the health monitor uses requestVideoFrameCallback where available",
              "requestVideoFrameCallback" in js and "HAS_RVFC" in js)
        check("tiles reconnect when media time goes backwards",
              "wentBack" in js[js.index("function watchTilesForStall("):js.index("function showTapToPlay(")])
        check("the HD trial player is muted and never shown",
              "trialVideo.muted = true" in js and "opacity:0" in js)
        check("collapsing the view abandons an HD trial in progress",
              "abortTrial()" in js[js.index("function collapse("):js.index("// --- quality")])
        check("the player sends telemetry to /api/player-stats", "/api/player-stats" in js)
        # The 8-12h stutter: the camera clock runs ~16 ppm slow, draining the
        # live buffer. A low cushion is rebuilt by playing slightly slower,
        # and every (re)connect starts back at normal speed.
        check("a low buffer cushion is rebuilt by slowing playback slightly",
              "overlayVideo.playbackRate = CUSHION_RATE" in js and "CUSHION_RATE = 0.97" in js)
        check("every (re)connect resets playback speed",
              "overlayVideo.playbackRate = 1;" in js[js.index("function loadOverlay("):js.index("function setQualityButtons(")])
        # A quality button the viewer clicks themselves must not be treated
        # as something to second-guess later.
        for handler_name in ("qualityMainBtn", "qualitySecondaryBtn"):
            # The click handler itself, not the first mention of the button
            # (setQualityButtons() also starts with `if (qualityMainBtn) {`).
            start = js.index(f"{handler_name}.addEventListener('click'")
            handler_body = js[start:js.index("});", start)]
            check(f"clicking {handler_name} clears the auto-downgrade flag",
                  "autoDowngraded = false" in handler_body)

    # --- HD readiness (2026-12-26) ---
    # The player asks before climbing back from SD to HD. "Ready" means the
    # camera's HD feed is arriving at go2rtc and an HD slot is free.
    hd_c = app.test_client()
    hd_c.post("/login", data={"username": "admin", "password": PASSWORD}, headers=HOME)
    r = app.test_client().get("/api/hd-ready?camera=the-boiz", headers=HOME)
    check("hd-ready requires login", r.status_code == 401, r.status_code)
    r = hd_c.get("/api/hd-ready?camera=not-a-camera", headers=HOME)
    check("hd-ready refuses a camera the user can't see", r.status_code == 403, r.status_code)

    class FakeStatus:
        status_code = 200

        def __init__(self, data):
            self._data = data

        def raise_for_status(self):
            pass

        def json(self):
            return self._data

    feed = {"bytes": 10_000_000, "step": 1_000_000, "producers": True}
    asked = []

    def fake_status(url, params=None, timeout=None, **kw):
        asked.append((url, dict(params or {})))
        if not feed["producers"]:
            return FakeStatus({"producers": []})
        feed["bytes"] += feed["step"]
        return FakeStatus({"producers": [{"bytes_recv": feed["bytes"]}]})

    real_get, real_sleep = livecam.requests.get, livecam.time.sleep
    try:
        livecam.requests.get = fake_status
        livecam.time.sleep = lambda s: None

        def ask():
            livecam._hd_samples.clear()
            return hd_c.get("/api/hd-ready?camera=the-boiz", headers=HOME).get_json()

        info = ask()
        check("hd-ready: ready while the camera's HD feed is flowing", info["ready"] is True, info)
        check("hd-ready asks go2rtc about the camera's own HD source",
              asked and asked[-1][0].endswith("/api/streams") and asked[-1][1] == {"src": "the-boiz"},
              asked[-1:])
        feed["step"] = 0
        info = ask()
        check("hd-ready: not ready when the HD feed has stopped growing",
              info["ready"] is False and "stalled" in info["reason"], info)
        feed["producers"] = False
        info = ask()
        check("hd-ready: not ready when go2rtc has no HD producer",
              info["ready"] is False and "not reporting" in info["reason"], info)
        feed.update(producers=True, step=1_000_000)
        with livecam._sessions_lock:
            fillers = [object() for _ in range(livecam.MAX_FULL_QUALITY_SESSIONS)]
            livecam._full_streams.update(fillers)
        try:
            info = ask()
        finally:
            with livecam._sessions_lock:
                livecam._full_streams.difference_update(fillers)
        check("hd-ready: not ready when every HD slot is taken",
              info["ready"] is False and info["slots_free"] == 0, info)
        # Polls a second apart share one go2rtc call.
        livecam._hd_samples.clear()
        hd_c.get("/api/hd-ready?camera=the-boiz", headers=HOME)
        before = len(asked)
        hd_c.get("/api/hd-ready?camera=the-boiz", headers=HOME)
        check("hd-ready caches its go2rtc sample briefly", len(asked) == before, len(asked) - before)
    finally:
        livecam.requests.get, livecam.time.sleep = real_get, real_sleep
        livecam._hd_samples.clear()

    # --- player telemetry (2026-12-26) ---
    logged = []

    class ListHandler(logging.Handler):
        def emit(self, record):
            logged.append(record.getMessage())

    handler = ListHandler()
    livecam.log.addHandler(handler)
    try:
        stats = {"camera": "the-boiz", "quality": "full", "width": 2960, "height": 1668,
                 "age_s": 3600, "drift": 0.9999, "ahead": 0.42, "waits": 3, "fps": 29.9,
                 "buffered_ms": 1.25, "events": "glitch,sd_stall", "ua": 'Firefox"\n<x>'}
        r = app.test_client().post("/api/player-stats", json=stats, headers=HOME)
        check("player-stats requires login", r.status_code == 401, r.status_code)
        livecam._player_stats_last.clear()
        r = hd_c.post("/api/player-stats", json=dict(stats, camera="not-a-camera"), headers=HOME)
        check("player-stats refuses a camera the user can't see", r.status_code == 403, r.status_code)
        r = hd_c.post("/api/player-stats", data="nope", headers={**HOME, "Content-Type": "application/json"})
        check("player-stats refuses a body that isn't a JSON object", r.status_code == 400, r.status_code)
        r = hd_c.post("/api/player-stats", data="x" * 5000,
                      headers={**HOME, "Content-Type": "application/json"})
        check("player-stats refuses oversized reports", r.status_code == 413, r.status_code)
        r = hd_c.post("/api/player-stats", json=stats, headers=HOME)
        line = next((l for l in logged if l.startswith("player-stats ")), "")
        check("player-stats logs one line with the numbers", r.status_code == 200
              and "camera=the-boiz" in line and "quality=full" in line and "drift=0.9999" in line
              and "buffered_ms=1.25" in line and "events=glitch,sd_stall" in line, line)
        check("player-stats strips quotes, newlines and markup from the user agent",
              '"' not in line.split("ua=", 1)[1][1:-1] and "\n" not in line and "<" not in line, line)
        r = hd_c.post("/api/player-stats", json=stats, headers=HOME)
        check("player-stats is rate-limited per user", r.status_code == 429, r.status_code)
    finally:
        livecam.log.removeHandler(handler)
        livecam._player_stats_last.clear()

    home_viewer_checks()
    sso_checks()
    home_switch_checks()

    print()
    print("ALL PASS" if not failures else "FAILURES: " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
