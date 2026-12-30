# livecam

The front door to the camera stack on the `frigate` VM (see the `frigate`
role in the ansible repo), which is split across two backends:
[Frigate](https://frigate.video/) does recording, retention, the scrub
timeline and export, while [go2rtc](https://github.com/AlexxIT/go2rtc)
serves live view by remuxing the camera stream without decoding it. Frigate
ships that go2rtc and records through it, so one connection per camera
serves both jobs.

This replaced ZoneMinder, which recorded correctly but was event-oriented
rather than timeline-oriented -- no continuous scrub bar, no live previews
on the console -- and needed a second login of its own.

Neither backend is reachable from outside the LAN. Only this app is, so its
checks cannot be sidestepped by hitting go2rtc or Frigate directly.

What this app adds on top of the backends:

- Its **own login**, and its own dashboard of live tiles. Everyday viewing
  never touches Frigate's UI, which matters because most of the people
  using this are not technical.
- A per-user **time-of-day viewing window**, re-checked continuously while a
  stream is running -- not just at login -- so a window closing mid-view
  actually cuts the stream off.
- Real per-user **audio gating**. Live view is served from go2rtc, which
  publishes a genuinely audio-free variant of each camera, so gating is a
  matter of which stream gets requested rather than anything this app does
  to the media. Verified against a live camera: the `_noaudio` track list is
  video-only, not merely muted.

  Audio is also **opt-in per view**, not implied by permission. The expanded
  view is served the audio-free stream and starts muted; pressing the sound
  button re-requests the audio-bearing variant. This is not cosmetic --
  browsers block audible autoplay, and an unmuted element carrying an AAC
  track is why the expanded view used to sit frozen on its first frame while
  the server happily delivered ~7 Mbps of perfectly good video to it. The
  button press is the user gesture the autoplay policy wants. The cameras
  encode 8 kHz mono at a low level (peaks around -14 dB), so there is also a
  WebAudio gain stage behind the boost slider -- a video element's own
  volume caps at 1.0 and cannot make a quiet source louder.
- **Bandwidth discipline**: tiles use the camera's own 704x480 substream
  (~0.65 Mbps) and only the expanded view pulls the full 2960x1668 feed
  (~7 Mbps), with a cap on concurrent full-quality streams and a heartbeat
  that tears down abandoned tabs.
- An **egress counter** and a **"you're at home" banner**, both described
  below.
- **PTZ control**, for cameras that support it -- talking straight to the
  camera over ONVIF, described below.

## Sign-in through Authentik

Most people sign in with **"Sign in with Levantine"**: Authentik
(auth.levantine.io), with a passkey, and one sign-in for every home app. It's
the standard OIDC authorization-code flow with PKCE, written with `requests`
(`/login/sso` → Authentik → `/auth/callback`). What a person may do comes from
their Authentik groups:

| Group | Grants |
|---|---|
| `admins` | every camera, sound, PTZ, talk, recordings (Frigate) and the audit log |
| `cam-<camera>` | watch that camera (names as in `permissions.yml`) |
| `cam-audio` | sound on the cameras they may watch |
| `cam-ptz` | PTZ and talk on them (the camera must also declare it in `cameras.yml`) |

Groups are read at sign-in; a change in Authentik applies at the next sign-in.
No groups claim means no access. Configuration: `OIDC_ISSUER`,
`OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` (unset = password form only). The
Authentik side is in the ansible repo (`roles/applications/authentik/files/
blueprints/40-apps.yaml`, provider `livecam`).

The password form is still there, folded away under "Use a livecam account
instead", for the accounts below -- the break-glass admin above all.

## Accounts

**One login per person.** livecam authenticates, and Frigate's own login is
disabled in favour of proxy authentication -- livecam passes the username on
in `X-Forwarded-User`, which Frigate trusts because it is reachable only on
the LAN. ZoneMinder needed a second account per person; this does not.

A login is **remembered on the device for 24 hours**
(`SESSION_LIFETIME_HOURS`), counted from the login itself rather than
extended by activity, and enforced server-side as well as by the cookie's
expiry. Home and away share one address, so they share the login too.

Access to the recorded archive is a **separate grant** (`recordings: true`)
from live viewing. Frigate has no per-camera or per-audio gating matching
this app's model -- anyone who reaches it sees every camera and hears
recorded audio -- so a user allowed one camera, or no audio, must not simply
inherit the archive. It is off by default.

An earlier version had no accounts of its own and instead resolved a
forwarded `ZMSESSID` cookie back to a ZoneMinder username by reading its
`Sessions` table and regex-matching PHP's session serialization. That is
gone, along with ZoneMinder itself.

Accounts are provisioned by hand -- there are a handful of family users and
no self-registration. Users live in `permissions.yml` (deployed by the
ansible repo's `livecam` role), where each gains a `password_hash` beside
their `cameras` / `audio` / `time_window` entries, so one file answers both
"who exists" and "what may they see". Only the hash is committed, never the
password:

```
python3 -c "from werkzeug.security import generate_password_hash as h; import getpass; print(h(getpass.getpass()))"
```

**Watching at home without signing in.** On the home network, anyone can
open livecam and watch the live video without an account: the built-in
`home-network` viewer. It gets video only (no audio, PTZ, talk, soundboard,
recordings or audit page) and only on requests the home proxy vouched for
(`X-Homelab-Route: home`, set by `service`'s nginx and overwritten with
`external` on the AWS route, so a visitor can't fake it). "Sign in for sound
& more" on the page switches to the person's own account. It is configured
by a reserved entry in `permissions.yml`; delete the entry to turn it off:

```yaml
_home_viewer:
  cameras: all     # every camera any account can see, or a list of names
```

## One address, two routes

`livecam.levantine.io` works everywhere. Outside the house, public DNS
resolves it to the AWS bastion, which relays into the house over WireGuard;
every frame is billed as egress. At home, the router's own DNS resolves the
same name to `service` (10.69.69.50), which proxies to the Docker host, so
nothing leaves the house. `service` is in the middle because the home LAN
can't route to the lab network (192.168.1.0/24) itself.

The app can't tell the routes apart by hostname, so the proxies say: `service`
sets `X-Homelab-Route: home`, the public path sets `external`, and both replace
anything the client sent. A missing or unknown value counts as external. That
one signal (`is_public_request()`) decides:

- whether bytes count on the egress meter;
- SD (external) or HD (home) as the default quality;
- the "still watching?" prompt, which exists only on the external route;
- whether watching keeps the login alive past 24 hours (home only).

The small "Local connection / External connection" label is
`/__route/banner.js`, served by the proxies, not by this app (ansible repo,
`roles/os_configs/nginx_reverse_proxy`). It notices when a phone changes
network with the page open, and the dashboard then reloads.

A device that brings its own DNS (Android Private DNS, a VPN, iCloud Private
Relay) takes the external route even at home, and the label says so.

`livecam-lan.levantine.io` is the older home-only name. The uptime probe and
go2rtc's clip downloads still use it inside the lab.

### At home but on the AWS route: switch to the home address

Split DNS only works when the device asks the router. Browser secure DNS,
Android Private DNS, iCloud Private Relay or a cache from outside give the
public address even at home -- video then crosses AWS (egress) and gets the
public route's idle prompts. So livecam also checks where a visitor really is:

- it learns the house's public IP (`HOUSE_IP_URL`, from inside the lab, every
  `HOUSE_IP_REFRESH_SECONDS`);
- a page request through AWS from that IP is redirected to `HOME_HOSTNAME`
  (`livecam-lan.levantine.io`, whose *public* DNS record is service's home
  address, so any DNS works), same path;
- an open page notices too: the heartbeat reply carries `home_url` and the page
  moves itself; and on the home address, two heartbeats with no answer at all
  (the phone left the house) move it to `PUBLIC_HOSTNAME`.

The sign-in round trip and video requests are never redirected. Unset
`HOME_HOSTNAME` turns it off.

## Audit log

`/audit` lists every visit to the live view over the last 30 days: when, which
account, the device (browser and platform, from the User-Agent), the IP,
whether it came in over WAN or LAN, how long a video was actually watched,
and how much data it moved. *Watched* counts only heartbeat intervals during
which the browser reported a playing, visible video, so a tab left in the
background or a locked phone does not inflate it. Rows live in SQLite beside
the egress counter and are kept for 90 days. It is a separate grant,
`audit: true`, because it shows every account's viewing.

Above the history, **Active sessions** lists every page open right now --
who, which device, and which cameras it is streaming at what quality --
with a **Terminate** button. Terminating stops that device's streams at
once and revokes its login (by a per-device session id, so other devices on
the same account carry on); the device sees "Session ended" and must log in
again. Revocations are kept in `audit.db`, so a restart cannot undo one.

If livecam restarts (a deploy), open pages are not reloaded: their next
heartbeat gets 410, they fetch a replacement token from `/api/token`, and
restart their streams in place -- a camera open full screen stays open.

## Background viewing

On the home route there is no "still watching?" prompt at all, and a
login stays valid for as long as a video is actually playing (each heartbeat
from a playing page slides the 24-hour window). The external route keeps
both limits, since every byte there is billed.

Switching apps, locking the phone or hiding the tab stops every stream at
once, and coming back resumes exactly what was on screen. HLS segment
requests (the iOS path) are refused once the page's heartbeat lapses, the
same rule the MP4 path applies per chunk -- before this, iOS's native player
kept fetching on its own while the phone was locked.

## Playback health (HD/SD and recovery)

The expanded view checks its own playback every second (`watchForStall()` in
`templates/index.html`):

- **Stall:** the video stops advancing.
- **Stutter:** repeated short freezes, or 3+ waits within 30s. This is how a
  page that has streamed for many hours used to degrade.
- **Glitch:** time going backwards, or the clock running while no new frames
  are shown. This is the "flips between two frames forever" state that
  followed camera blips, which an only-checks-for-a-stall watchdog never saw.
- **Overload:** more than 15% of frames dropped.

A glitch or stutter reconnects at the same quality. HD trouble drops to SD
within 3s.

After an automatic drop, HD comes back by itself. Once SD has been clean for
10s and `/api/hd-ready` says the camera's HD feed is flowing and an HD slot is
free, HD is tried in a hidden, muted player. The visible player switches only
if that trial plays cleanly, so failed tries are never seen. Each time HD fails
again within a minute, the wait doubles (10, 20, 40, then a 60s cap). Five clean
minutes of HD reset it. Picking SD by hand keeps SD.

The expanded view also reports playback numbers about once a minute to
`/api/player-stats`, one log line each:

    {container="livecam"} |= "player-stats"

The numbers are quality, buffer ahead, waits, dropped frames, presented fps, the
cost of reading `video.buffered`, and media-vs-wall-clock drift. That's the data
for diagnosing long-session problems.

## Egress counter

The meter shows the account's **real** AWS egress this month against the
100 GB/month free tier, with this app's camera traffic as a breakdown:
*"AWS data out this month: 23 GB of 100 GB free (cameras 2.1 GB)"*.

- The real figure comes from the homelab's egress tracker (ansible
  `roles/applications/monitoring/files/egress-tracker.py`), which accumulates
  the AWS bastion's network transmit counter per UTC month -- every site
  behind the edge, and Immich uploads forwarded into the house -- and
  publishes `aws_egress_month_bytes` to Prometheus. livecam queries it at
  `EGRESS_PROM_URL` (cached 60s, 2s timeout).
- If that is unset or unreachable, the meter falls back to camera traffic
  only and is labelled *camera traffic via AWS*: a lower bound on the bill.
- Camera traffic counts bytes served **via the external route only**; home
  traffic never leaves the house. Stored in SQLite on a writable volume
  (`/opt/livecam/data`), keyed by UTC `YYYY-MM`, accumulated in memory and
  flushed on size or age (and when a stream ends).

## PTZ

Deliberately **not** routed through Frigate, even though Frigate has its own ONVIF/PTZ support.
Live view already bypasses Frigate entirely -- video comes straight from go2rtc talking to the
camera's own RTSP endpoint -- and PTZ follows that same "direct to camera" half of the app, over
ONVIF, via [`onvif-zeep-async`](https://pypi.org/project/onvif-zeep-async/) (the same library
Frigate's own implementation uses internally, confirmed by reading `frigate/ptz/onvif.py` off the
deployed image rather than the docs, which were thin on exact call shapes). Nothing here depends
on Frigate being up, configured, or even aware a given camera supports PTZ.

ONVIF's `ContinuousMove`/`Stop` model is a natural fit for a hold-to-move UI: `pointerdown` sends
a direction, `pointerup` sends stop. Because `onvif-zeep-async` is asyncio-native and this app's
gunicorn workers are sync (`gthread`), PTZ requests are bridged onto one dedicated background
thread running a persistent event loop -- the same pattern Frigate itself uses to bridge its own
onvif controller into a sync-facing API. A persistent loop, not one per request, is what lets the
ONVIF connection and profile token be created once per camera and reused, rather than paying a
full handshake on every button press.

**Two independent gates**, both required before a camera's controls appear or a command is
accepted: a `ptz:` grant in `permissions.yml` (same `true`/`false`/`[camera, ...]` shape as
`audio`, intersected with `cameras` the same way), and the camera actually being declared in
`config/cameras.yml` (deployed separately from `permissions.yml` -- see that file's own header).
Today's fleet declares no PTZ cameras, so the feature ships completely inert: no controls render,
`POST /ptz/<camera>` refuses everything, regardless of any permission grant.

**Unverified until real hardware exists**: the ONVIF port, and whether the RTSP admin account
(`CAMERA_USERNAME`/`CAMERA_PASSWORD`, reused from the same Vault secret as streaming) also
authenticates ONVIF on this camera family. Both are documented assumptions in `cameras.yml`'s
example, not tested facts -- confirm them against the real camera before relying on this.

## Deploy

Same pattern as `thisper`: push to `master`, `.github/workflows/deploy.yml`
applies this repo's own `terraform/` (ECR repo, GitHub OIDC IAM role, the
`livecam.levantine.io` and `livecam-lan.levantine.io` DNS records), builds
and pushes the image to ECR, then triggers the same Semaphore "Deploy
Container" template thisper uses. The container name (`livecam`) is
registered in the ansible repo's
`inventories/production/group_vars/DockerHosts`, which is also where
its env vars, Vault-injected secrets and volumes are declared.

## Config

| Var | Purpose |
|---|---|
| `FRIGATE_URL` | Frigate on the `frigate` VM -- recordings, timeline, export |
| `GO2RTC_URL` | go2rtc (bundled with Frigate) -- live view only |
| `TALK_CLIP_BASE_URL` | Address go2rtc fetches soundboard clips from; must resolve on the `frigate` VM |
| `PERMISSIONS_FILE` | Per-user permission config (default `/app/config/permissions.yml`), see `config/permissions.yml.example` |
| `CAMERAS_FILE` | PTZ-capable cameras and their ONVIF details (default `/app/config/cameras.yml`) -- empty until real hardware exists |
| `CAMERA_USERNAME` / `CAMERA_PASSWORD` | Assumed-shared account for ONVIF, reusing the RTSP credentials already in Vault at `kv/data/cameras/amcrest` -- overridable per camera in `CAMERAS_FILE` |
| `FLASK_SECRET_KEY` | Flask session secret -- from Vault, `kv/data/livecam/admin` |
| `EGRESS_PROM_URL` | Prometheus base URL for the account-wide egress figure (`aws_egress_month_bytes`); unset = camera traffic only |
| `EGRESS_DB` | SQLite path for the egress counter (default `/app/data/egress.db`) |
| `FREE_TIER_BYTES` | Free-tier allowance the meter is drawn against (default 100 GB) |
| `MAX_FULL_QUALITY_SESSIONS` | Concurrent full-res live viewers before extra ones are served the substream (default 4) |
| `HEARTBEAT_TIMEOUT_SECONDS` | Live stream is torn down after this long without a heartbeat (default 600) |
| `SESSION_LIFETIME_HOURS` | How long a login is remembered on a device, counted from the login (default 24) |
| `AUDIT_DB` | SQLite path for the viewing audit log (default `/app/data/audit.db`) |
| `AUDIT_RETENTION_DAYS` | How long audit rows are kept (default 90) |
| `LAN_HEARTBEAT_TIMEOUT_SECONDS` | How long the server keeps a LAN page's token after its heartbeats stop (default 900) -- there is no idle prompt on the LAN |
| `SESSION_COOKIE_SECURE` | Off by default: plain HTTP to this container is a supported path (nginx-proxy runs `HTTPS_METHOD=noredirect`, and the AWS relay arrives over HTTP), and setting it without that being true end to end makes login loop silently |

## Known caveat

Frigate is served under `/frigate/` via `X-Ingress-Path`. Frigate documents
that **its own go2rtc live streams do not work under a subpath** -- which is
fine here precisely because livecam owns live view and Frigate is wanted for
recordings, scrubbing and export. If that ever bites, the fallback is a
dedicated `frigate-lan.levantine.io` vhost on `service` alongside the
livecam one.
