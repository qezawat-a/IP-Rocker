# IP ROCKER

Finds Cloudflare edge addresses that are **clean and fast**, not merely fast.

Most edge scanners rank by latency. That produces addresses which ping well and
then fail in practice: reset mid-session by filtering, unable to sustain a
transfer, refusing WebSocket upgrades, or flagged as proxy and abuse sources by
the reputation databases sites use to decide whether to show you a captcha.

IP ROCKER measures all of that, then ranks cleanliness above speed.

## What it actually checks

| Stage | Check | Why it matters |
|---|---|---|
| 1 | Weighted candidate generation | Cloudflare blocks differ enormously in pollution. Probe budget goes where clean addresses live instead of uniformly at random. |
| 2 | TLS handshake + `/cdn-cgi/trace` | Confirms a real Cloudflare edge answered, not a middlebox impersonating one. |
| 3 | Idle hold | Keeps a connection open with no traffic. Filtering that permits the first request and then sends a reset is caught here — the single most common false positive in latency-only scanners. |
| 4 | Real payload transfer | Downloads (and optionally uploads) actual bytes through the edge to `speed.cloudflare.com`. Rejects paths that answer but cannot carry traffic. |
| 5 | WebSocket upgrade | Verifies the transport a CDN-fronted config depends on. An edge serving HTTP but refusing upgrades is useless for that purpose. |
| 6 | Neighbour expansion | A working edge usually sits in a run of working edges. Every hit is expanded outward, turning a few lucky draws into a usable list. |
| 7 | Long test (optional) | Keeps one connection busy for 15 s on the top survivors. Catches filters that only reset a flow after 10-15 s of real traffic. |
| 8 | Reputation rating (optional) | Rates answering addresses for proxy / VPN / Tor / abuse flags plus owner and ASN abuse ratios. |
| 9 | Composite ranking | Latency 35%, stability 35%, download 20%, upload 10%. |

### Optional tests

- **Upload test** (`-upload <bytes>`, Android: Settings → Upload test). A
  network failure is retried once; a refusal from the speed-test server itself
  (for example HTTP 429 when thousands of edges are tested in a row) is shown
  as *upload skipped* and does not reject the edge.
- **Long test** (`-long-test`, `-long-test-ms`, Android: Settings → Long test).
  Always talks to `speed.cloudflare.com`, so it works with a custom SNI/Host
  from your own config. Two failures in a row or three slow rounds (under
  64 KB/s) reject the edge.

### Measured block pollution

Sampling the reputation of random addresses across Cloudflare's published
ranges shows the difference is real, and per-address rather than per-ASN:

```
block               n    abuser  proxy   vpn
103.21.244.0/22     5      80%    100%   100%
108.162.192.0/18   25       4%      4%     4%
173.245.48.0/20    25       0%      8%     4%
190.93.240.0/20    25       0%      4%   100%
131.0.72.0/22      25       0%      0%   100%
104.16.0.0/13      25       0%      8%     0%
162.158.0.0/15     25       0%      0%     0%
172.64.0.0/13      25       0%      0%     0%
104.24.0.0/14      25       0%      0%     0%
```

Those figures drive the block weights in `internal/cfranges`. The worst subnets
are skipped outright.

Note that "datacenter address" is *not* penalised. Every Cloudflare edge is one,
so penalising it would rank all candidates equally badly and destroy the signal.

## Reputation data

Reputation lookups are opt-in on the CLI (`-reputation`) and on by default in
the Android app and terminal UI (Settings → Reputation check to turn them
off). Provider: [ipwho.is](https://ipwho.is) — one keyless lookup per surviving
address, with backoff retries on HTTP 429, run at low concurrency so a full
scan's worth of hits is rated without hammering the free endpoint. (An earlier
README described a bulk POST provider that was never implemented; the code has
always used per-address ipwho.is lookups.)

An address that could not be rated is **never** reported as clean: it carries
a "reputation unverified" note, and if the provider is unreachable the report
says results are not verified clean instead of silently passing risky
addresses.

## Install

### Android

Grab the APK from the [releases page](https://github.com/qezawat-a/IP-Rocker/releases/latest):

| File | Use |
|---|---|
| `IP-ROCKER-<version>-android-universal.apk` | Any device (largest) |
| `IP-ROCKER-<version>-android-arm64-v8a.apk` | Modern 64-bit phones |
| `IP-ROCKER-<version>-android-armeabi-v7a.apk` | Older 32-bit phones |
| `IP-ROCKER-<version>-android-x86_64.apk` | Emulators / x86 tablets |
| `IP-ROCKER-<version>-android-release.aab` | Android App Bundle, for Play Store upload |

Enable "install from unknown sources" if prompted. The app requests network
access plus the foreground-service/notification/wake-lock permissions a
background scan needs; nothing is stored off-device and there is no account.

### CLI

Download a binary from the releases page, or build it:

```bash
go build -o iprocker ./cmd/iprocker
# or: make build   (version-stamped; outputs ./iprocker)
```

## Usage

```bash
# Balanced scan of 400 addresses
./iprocker

# Use your own config's front, so results match real traffic
./iprocker -sni panel.example.com -host panel.example.com -ws-path '/?ed=2560' -require-ws

# Or pin everything from a config link
./iprocker -config 'vless://...'

# Several ports, plus the long test on the best results
./iprocker -ports 443,2053,8443 -long-test

# Only accept addresses clean on every axis, with reputation lookups
./iprocker -strict -reputation -count 1500

# IPv4 + IPv6
./iprocker -family 46

# Export (raw ip:port, or clash / singbox / base64 configs)
./iprocker -out clean.txt -json report.json
./iprocker -format clash -uuid <your-uuid> -out clash.yaml
```

Sample output:

```
Probed 420 addresses in 19.872s — 335 answered, 30 usable

IP                                       PORT   SCORE  LATENCY  JITTER   DOWNLOAD  COLO   STATUS
-------------------------------------------------------------------------------------------------------------
2606:4700:7::681b:a850                   443    63.0   1214ms   0ms      -         FRA
172.64.117.194                           443    59.5   1394ms   0ms      -         FRA

Best: [2606:4700:7::681b:a850]:443 — score 63.0
```

IPv6 endpoints are always written bracketed (`[addr]:port`) in output and
exports, so they paste back into a list or client unchanged. If your network
has no IPv6 route, an IPv6 scan says so up front (one preflight dial) and
continues with IPv4 instead of burning the whole budget on timeouts — your
own IPv6 ranges are still tried.

### Flags

| Flag | Default | Meaning |
|---|---|---|
| `-count` | 400 | Addresses probed in the first pass |
| `-concurrency` | 64 | Parallel probes |
| `-port` | 443 | Edge port |
| `-ports` | | Several ports, e.g. `443,2053,8443`; `all` uses every Cloudflare TLS port |
| `-family` | 4 | `4`, `46` (IPv4 + IPv6) or `6` |
| `-mode` | http | `tcp`, `tls` or `http` |
| `-tries` | 3 | Attempts per address |
| `-timeout` | 6s | Per-attempt timeout |
| `-hold` | 3s | Idle hold duration; `0` disables the reset check |
| `-download` | 1048576 | Download sample bytes; `0` disables |
| `-min-speed` | 0 | Reject addresses slower than this many KB/s (needs a download sample) |
| `-upload` | 0 | Upload sample bytes; `0` disables |
| `-long-test` / `-long-test-ms` | false / 15000 | Sustained test on the top survivors |
| `-ws-path` | | WebSocket path to verify |
| `-require-ws` | false | Reject edges refusing the upgrade |
| `-sni` / `-host` | rotating | TLS server name / HTTP Host header |
| `-config` | | `vless://`, `trojan://` or `vmess://` link to pin SNI/Host/path/port |
| `-strict` | false | Accept only fully clean addresses |
| `-reputation` | false | Look up IP reputation for each result |
| `-cidr` / `-only-cidr` | | Extra ranges / restrict scope to them |
| `-ips` | | Read a list file; `auto` uses `ips.txt` in the current folder or next to the binary |
| `-top` | 20 | How many results to print |
| `-out` / `-json` | | Write results / full JSON report |
| `-format` / `-uuid` | raw | Export as `raw`, `clash`, `singbox` or `base64`; uuid for config exports |
| `-ui` / `-no-ui` | auto | Force the terminal UI / the plain scan |
| `-quiet` / `-version` | | Hide progress / print version |

### Custom IP lists (ips.txt)

Custom lists take IPv4 and IPv6, bare addresses or CIDRs, one per line or
separated by commas or spaces. `1.2.3.4:443`, `[2606:4700::1]`,
`[2606:4700::1]:443`, CRLF files and `#` comments all work; lines that are not
addresses are skipped with a warning.

- **CLI flags:** `iprocker -no-ui -only-cidr` with no list scans `ips.txt` from
  the current folder (or next to the binary). `-ips auto`, `-ips my.txt` or a
  positional file path also work.
- **Terminal UI:** an `ips.txt` in the folder is preloaded as the custom list;
  press `f` on the setup page to scan only it (or type a path when there is
  none). In the paste editor, `enter` adds a line, `ctrl+d` accepts and
  `ctrl+o` loads `ips.txt`.
- **Android:** Settings → Custom ranges → *Import file*, or paste the list.

Ranges added on top of the built-in Cloudflare blocks (without `-only-cidr` /
"Only these ranges") get a guaranteed 25% share of the probe budget, each entry
equally likely — a pasted single address is always actually probed, including
IPv6 addresses the Android app seeds from DNS `AAAA` records when the IPv6
toggle is on. (Previously such entries were mixed into size-weighted pools and
a pasted IPv6 `/128` was drawn ~never.)

Exports write IPv6 as `[addr]:port`, so a saved list can be imported again.

## A note on REALITY

REALITY cannot be fronted by Cloudflare, and the app rejects such links with an
explanation rather than producing a scan that cannot help. REALITY requires the
TLS handshake to reach your origin untouched; a Cloudflare proxy terminates TLS
at the edge, so the handshake never arrives. Use VLESS or Trojan over WebSocket
with TLS instead — that is what this tool is built for.

## Build the Android app

```bash
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME=$ANDROID_HOME/ndk/<version>

./android/build_aar.sh            # Go core -> android/app/libs/iprocker.aar
cd android && ./gradlew :app:assembleDebug
# Release APKs (per-ABI + universal) and the Play bundle:
cd android && ./gradlew :app:assembleRelease :app:bundleRelease
```

`versionCode` is derived from the version in CI (`major*10000 + minor*100 +
patch`, so every release upgrades cleanly over the previous one); local builds
fall back to the git commit count.

### Signed release APKs and AAB in CI

`.github/workflows/release.yml` builds signed APKs when four repository secrets
are present. Without them it still produces installable debug-signed APKs, so a
release is never blocked on signing setup.

Generate a keystore:

```bash
keytool -genkeypair -v \
  -keystore release.keystore \
  -alias iprocker \
  -keyalg RSA -keysize 2048 -validity 10000
base64 -w0 release.keystore   # paste this as ANDROID_KEYSTORE_BASE64
```

Then add under Settings → Secrets and variables → Actions:

| Secret | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | base64 of `release.keystore` |
| `ANDROID_KEYSTORE_PASSWORD` | store password you chose |
| `ANDROID_KEY_ALIAS` | `iprocker` |
| `ANDROID_KEY_PASSWORD` | key password you chose |

Keep `release.keystore` safe and backed up. Losing it means future APKs cannot
be installed as an update over existing ones.

## Layout

```
cmd/iprocker/          CLI
internal/cfranges/     Weighted Cloudflare range generation, neighbour expansion
internal/probe/        TLS, trace, hold, transfer and WebSocket measurement
internal/reputation/   Per-address reputation client, risk scoring, verdicts
internal/score/        Composite ranking
internal/scanner/      Phase orchestration
mobile/                gomobile bindings and config-link parsing
android/               Kotlin Compose app
```

## Licence

MIT.
