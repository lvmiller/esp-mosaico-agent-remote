# ESP-Mosaico Agent Remote

Agent Remote is an ESP-Mosaico S31 touch dashboard for reviewing and interacting
with agent sessions on trusted computers. The Focus dashboard and SSH identity
vault run on the device; Herdr Core, Hermes Gateway, Codex and any provider calls
run on the computer. The current transport is pinned SSH over a shared local
network. This is lab firmware for disposable accounts and data, not a
production-grade credential holder or a remote-access gateway.

[Status](#status-and-evidence) · [Workspace setup](#workspace) ·
[Firmware builds](#firmware-profiles) · [Device operation](#device-operation) ·
[Security boundaries](#security-boundaries) · [Recovery](#update-and-recovery) ·
[Verification](#verification) · [Roadmap](#roadmap)

## Status and evidence

| Area | Established | Not established |
| --- | --- | --- |
| S31 application | `1.5.2-development` confirmed on S31, including the rotated camera viewfinder fix and a successful QR scan. Offline QR key exchange succeeded. | QR pairing is not a successful network login. Hardware confirmation of the development image does not qualify the production profile. |
| Vault and SSH diagnostics | Earlier dedicated S31 RAM/NVS diagnostics and concurrent pinned SSH to two disposable peers passed. | Those checks did not use real services or qualify production credential storage. |
| Live Herdr and Hermes | Isolated integration tests exercise the protocol and authorization paths described below. Live device connection was blocked because the S31 and computers had no shared on-link IPv4 network. | Real session discovery and control on S31 are not qualified. |
| Model discovery | Profile discovery on capability refusal is read-only. One-shot **Ask a model** is disabled; no fallback route is used. | Provider calls and billing behavior still need device qualification. |
| Other device behavior | The intended operation and test procedures below document the current build. | Dictation, battery behavior, lock behavior and service qualification still need device work. |
| Recovery and networking | Retained Vibe Mode 0.5.0 provides a USB recovery path on the lab configuration described below. | No privileged deployment or shipped private-network transport. [MicroLink Stage D](#microlink-stage-d) is a separate, unqualified development build. |

## Device operation

The Focus dashboard runs locally. Device builds start locked and offline.
Use **Create new vault** once, confirm a 12–128 character passphrase, then
use **Unlock** on subsequent boots. Use disposable data only: local bundles
are unsigned. Neither boot nor unlock starts Wi-Fi or signs in to a new host.

On **Unlock**, tap **Show** to check the passphrase as you type. A raised
dot marks a space. Tap **Hide** to return to the character count without
erasing your entry. Visibility resets after 15 seconds without typing, on
OK, Cancel or Lock, and for each new attempt. Vault creation stays masked.

**Lock** clears the screen and volatile session data. Five minutes without
local input locks and turns off the display on USB and battery. Tap the screen
or press AI once to wake, then unlock. Idle lock allows counts only, not a fresh
login. When awake, press AI for Back or hold for Home.
For USB recovery, hold AI during power-on to enter retained Vibe Mode.
A lost passphrase cannot be recovered; revoke enrolled keys on each computer.

### Connect a computer

1. Provision WPA2/3 Personal Wi-Fi in Vibe Mode. Use the computer's name
   (up to 45 ASCII characters) or its local IPv4. Bare names and `.local`
   use mDNS; other qualified names require a local DNS server. Each new
   connection requires one unique IPv4 on the same subnet and the pinned key.
   A name is not an SSH config alias.

   **Scan instead of typing:** On the trusted Mac or Linux computer, run
   this from `agent_remote/` with its actual name and dedicated SSH account:

   ```sh
   uv run --script tools/pair_host.py studio.local --user lab --herdr -o pairing.png
   ```

   Omit `--herdr` without a local Herdr Core. Use `--port` for a nonstandard
   port and `--host-key` for a trusted Ed25519 server `.pub` file other than
   `/etc/ssh/ssh_host_ed25519_key.pub`. With `segno==1.6.6` installed, use
   `python3 tools/pair_host.py` instead of `uv run --script tools/pair_host.py`.
   No server lookup, password or private key is needed. Keep the PNG private:
   it identifies the account and computer.

   Open the PNG, unlock the device and choose **Hosts → Scan QR**. Center
   one code inside the guides in the left camera's live grayscale view.
   The full camera frame is scanned. Back, Lock or 45 seconds ends the scan.
   The preview stays on the device and no photos are saved.
   Nothing is saved or connected by scanning. An included Core ID prefills
   Herdr for this unlock only; rescan and confirm **Use Core ID** to restore
   it for an existing matching account and pin.

   **Manual entry:** Choose **Hosts → Add SSH host**. Enter the computer name
   or local IPv4 address, a dedicated SSH username (1–20 characters),
   port (blank for 22) and the trusted host key's SHA-256 digest as 64 lowercase
   hex digits. Obtain it directly on the trusted computer, not from a network
   scan. For an Ed25519 SSH server key on macOS or Linux, for example:

   ```sh
   awk '{print $2}' /etc/ssh/ssh_host_ed25519_key.pub | openssl base64 -d -A | openssl dgst -sha256
   ```

2. Compare every page against the trusted computer and tap **Save key**.
   **Show QR** displays the same `ssh-ed25519` public key as plain text in
   a QR code. Read it with a trusted offline scanner, or use the text view.
   Install only this one line manually on that account. The private key stays
   in the device vault. **Public key → Manage** allows rotation or forgetting
   when all services are disconnected. Neither operation revokes the old key.
   A changed host pin blocks login. Verify the change, then explicitly re-pair.
3. Open the host's **Services**. Choose **Herdr**, enter the trusted Core ID
   and review. View-only is the default. **Set policy** optionally binds an
   exact direct executable and reported app, and/or a template name and its
   expected command. Leave optional fields blank to skip. Never enroll a shell,
   multiplexer or program that can return to a shell.
4. Choose **Hermes** to attach to an existing Gateway. **Set preset** optionally
   selects an exact profile for new CLI sessions. Only after an absent Gateway
   is reported can you explicitly allow a start. Both integrations can run on
   the same computer or different computers. Service policies last for that
   connection, not across hard locks. These are real SSH logins; the UI's
   command restrictions do not sandbox a stolen key.
5. **Sessions** lists Herdr terminals and authorized Hermes profiles and jobs.
   Open a profile for server search or filters. Open a job for details and
   transcript pages; **Resume** is a separate request. Review the target and
   all pages before sending, stopping, starting or choosing a one-time approval
   or denial. Actions may use the computer's configured providers and incur cost.
   Unknown delivery is not retried. Check the computer before acting again.

Select a connected service again to disconnect it. Idle lock discards the
decrypted vault, transcripts and private control channels. It retains only
authenticated SSH links and connection metadata for fresh views after unlock;
Herdr monitors anonymous review counts, while Hermes waits for unlock. Manual
lock closes all services and stops Wi-Fi. Codex disconnects on either lock.
Closing a connection does not guarantee that remote jobs stop.

**Delete a saved host:** Disconnect all services. In **Hosts**, select the saved
host, then choose **Public key → Manage → Forget** and confirm. Remove that
device key from the enrolled account on the computer as well; forgetting it on
the device does not revoke it on the computer.

## Security boundaries

- **Trust the computer and USB connection.** Use dedicated, low-privilege
  accounts and a trusted USB host on a controlled shared Wi-Fi network. The
  app requires a unique on-link IPv4 address and a verified SSH host pin.
  It does not expose an inbound SSH gateway or provide internet roaming.
- **Separate confirmation from authorization.** Target and action reviews
  constrain what the UI requests. They do not sandbox a stolen SSH key, a
  compromised host, or a remote provider. Revoke device keys on the hosts
  after loss, forget or suspected compromise. A dropped transport is not
  proof that a requested action stopped.
- **Protect data off-device too.** Keep pairing images, backups and
  diagnostics private. A remote computer or provider may receive prompts,
  workspace contents or explicitly submitted audio. Never rely on the device
  to enforce upstream billing limits.
- **Do not enroll privileged credentials.** The current local bundles are
  unsigned. Physical access can bypass application-level protections via
  replacement or rollback; the profile called `production` changes capture
  availability, not that trust model. See [Credential storage](#credential-storage)
  for vault scope and [Update and recovery](#update-and-recovery) for the
  separate Vibe Mode boundary.

## Firmware profiles

- `production` (default) does not link a screen capture backend.
- `development` permits USB screenshots of the public startup screen and
  diagnostics. Stop an active mirror before entering a passphrase. Opening a
  private screen disables capture and panel status until reboot. If a screenshot
  is starting, wait for it to finish and tap Unlock again. On the public
  lock screen, USB `iris rpc 0x4152 4` reports whether Display Off succeeded.
  This read-only check cannot wake the display. Use only a trusted computer.

Both profiles keep USB recovery and local touch. Neither registers remote touch
or enables Iris TCP, automatic USB ROM entry, console capture or crash dumps.
These settings apply to the normal application, not the separate Vibe Mode image.

Set up the [pinned sibling workspace](#workspace) first. Use a dedicated
ESP-IDF checkout: Espressif's camera component applies DVP and sensor patches
during configuration. Do not point it at an SDK shared with unrelated projects.

With the pinned ESP-IDF active and `ESP_IRIS_PYTHON` pointing to the prepared
Iris interpreter, run from `agent_remote/`:

```sh
idf.py -B build-production -DAGENT_REMOTE_PROFILE=production system-update-bundle
idf.py -B build-development -DAGENT_REMOTE_PROFILE=development system-update-bundle
python3 tests/verify_firmware_profiles.py build-production build-development
```

Use a separate fresh directory per profile. Each directory retains its selection
and contains `agent_remote-system-update.irisfw`. The bundle release and device
app version end in `-production` or `-development`. Check this suffix, not the
generic Iris capability list, before installing or connecting to a device.

### MicroLink Stage D

**Experimental, not qualified for use or redistribution.** Ordinary production and
development images have no VPN controls, client or VPN credential access. The
Stage C probe (`1.5.2-ml-development`) remains offline: even an application call
to `microlink_start` fails to link. Only `1.5.2-ml-live-development` permits
networking through **Hosts → Tailscale**. Never flash the probe. Review the
[qualification gates](#roadmap) and the complete tailnet policy before
considering a supervised hardware trial. A build or simulator run does not
demonstrate that the service accepted a login.

**Interactive image only:**

1. Unlock locally and select **Hosts → Tailscale → Set UTC**. This uses saved
   Wi-Fi to suggest the current UTC date and time. Compare the ticking
   suggestion with UTC on a trusted phone or computer, then tap **Confirm**
   within 60 seconds. If it looks wrong or the network is unavailable, choose
   **Manual**, enter `YYYY-MM-DD` and `HH:MM:SS`, review, then tap **Set UTC**.
   **Retry** requests a new suggestion. Back, Home or lock cancels the lookup.
   To set the time again while disconnected, use **Settings → Set UTC**.
   Opening Hosts, unlocking and setting the clock never start the VPN.
2. For a new device, choose **Settings → Identity → Enroll**. Read the
   instructions and start login explicitly. Scan the private code with your
   phone; verify `https://login.tailscale.com` before approving the device in
   the browser. Never enter a Tailscale password or auth key on the board.
   Keep the screen private. The QR is not a host pairing code. Back, Home,
   lock, completion or a two-minute attempt timeout removes it. Cancelling
   locally cannot undo an approval already made in your browser.
3. **Connect** resumes a saved identity, not a new browser login. If approval is
   needed again, explicitly enroll. To replace an existing identity, confirm
   **Forget** first. Forget removes just this device's local VPN identity; it
   does not delete SSH hosts or revoke a node in the tailnet admin console.
4. **Connected** refers to the VPN, not an SSH login. First save the computer's
   numeric Tailscale IPv4, username, port and independently verified SSH host
   fingerprint using **Add SSH host**. Install its public key on the computer.
   Choose a matching online peer and review the exact destination, then choose
   Herdr or Hermes. Only one VPN service can be active. An idle WireGuard peer
   may need a handshake. Peer names do not establish identity; MagicDNS is not
   used. Unavailable, ambiguous or changed matches require a new selection.
5. On loss of the control connection the client can retry for up to one minute.
   A changed Wi-Fi lease requires an explicit connection. SSH does not reconnect
   automatically or fall back to the LAN. Lock closes the VPN even when unrelated
   LAN sessions can stay idle. Disconnect keeps a saved login only on clean
   authorized shutdown. If local storage is uncertain, do not assume deletion.

The [session controller](tests/microlink/vpn_session.c) separates explicit
enrollment from resuming a saved identity. Unlock does neither. A new login
cannot replace a saved identity until an explicit local **Forget**. Only a
positive authorization for the current attempt grants access. Rejection blocks
reuse but is not confirmation of remote revocation. **Logout** ends a local
session; **Forget** writes an authenticated empty record. Neither removes a
device from the tailnet admin console.

- The vault encrypts the machine, WireGuard and DISCO private keys together
  under the unlocked data key with a separate AES-GCM domain and fresh nonce.
  The eight SSH slots and v1 snapshots are unchanged. Peers stay in RAM.
  The only direct MicroLink flash access allowed by the verifier is the
  pinned WireGuard provider's 64-bit handshake timestamp (`ml_wg/ts_floor`).
  It prevents replay after reboot; it is not a peer, a key or trusted TLS time.
- Before resume, the vault verifies an empty replacement on disk. Only an
  authorized session that stops cleanly on lock or logout saves the keys back.
  A crash, interrupted login, revocation or stop timeout requires fresh
  authorization. An uncertain write is not proof of deletion. Explicit Forget
  can replace damaged VPN data without touching SSH. After a power loss an old
  authenticated record may survive a failed write; there is no anti-rollback
  or physical erase guarantee.
- Idle and hard lock immediately deny admission. A failed stop isolates the
  client for retry, without a vault handle. A denial during shutdown vetoes
  saving the identity even when its notification is still queued. A storage
  fault stays visible across repeated locks. Destruction and key erasure wait
  for a successful stop. Host tests drive authorization and delayed shutdown
  events; they do not prove service-side behavior or hardware shutdown timing.

**Clock and certificates.** On each boot the unlocked operator must confirm UTC
against a trusted phone or computer with the VPN stopped.
Each lookup waits up to 25 seconds for Wi-Fi, then sends one request to
[Cloudflare public NTP](https://developers.cloudflare.com/time-services/ntp/usage/)
(`162.159.200.1`, UDP port 123) and waits up to three seconds for a reply.
The provider sees your public IP. The request carries no account or device ID.
Network time is unauthenticated: a reply alone never sets the system clock.
There is no periodic sync. Manual entry cancels any pending lookup.
The [clock gate](tests/microlink/vpn_clock.c) accepts operator-confirmed UTC
(2025–2099). Trust lasts less than 24 hours. A backward uptime jump, wall-clock
error over two seconds relative to uptime, or expiry requires stopping and
reconfirming. This cannot detect an incorrect reference supplied by the operator.
Both control and DERP require certificate dates, chain and hostname verification.
A certificate error is not a reason to change the clock or skip verification.

**Private SSH.** One [route](tests/microlink/vpn_route.c) at a time must match a
current authorization ticket, saved slot, numeric tailnet IPv4, TCP port and
SHA-256 host pin. No MagicDNS, subnet routes, exit nodes or LAN fallback.
The client waits for that WireGuard peer, binds the socket to the owned interface
and its address, then passes the connected descriptor to ordinary pinned SSH.
The attempt has a ten-second deadline. Observed route loss, lock or revocation
blocks further work; an operation already in progress can finish. There is no
automatic SSH retry. Both MicroLink builds reject `100.64.0.0/10` via the Wi-Fi path,
including on overlapping networks. Ordinary builds retain their LAN behavior.

**Discovery and privacy.** No STUN servers are allowed. Upstream 2.3.0 can
probe a DERP-map host or `derp9.tailscale.com` on UDP 3478, with
`stun.l.google.com:19302` as fallback. DNS, IPv4/IPv6 probes, NAT checks and
retries can disclose source addresses, ports, timing and transaction identifiers.
The probe omits STUN instead of trusting a setting. That may reduce direct
connectivity and increase relay use. It does not make a future connection
anonymous: coordination, local endpoint announcements, peer discovery and
relay traffic still expose metadata. The optional HTTP configuration server,
MicroLink OTA and NAT66 modules are excluded. Subnet and exit-node routing
are disabled; the packet filter still uses the address-range helpers.

**Least privilege.** The [example policy](tests/microlink/grants.example.json)
is a complete synthetic test policy, **not a patch to paste into a live tailnet**.
It permits one device to reach only two specific SSH endpoints. Use ordinary
SSH public-key authentication, a restricted service account and only needed
commands, without forwarding. Recheck device/IP ownership before use. The
offline checker accepts only this narrow JSON format and rejects unexamined
rules, ACLs, duplicate keys and overlapping access. It cannot verify a live
tailnet. [Grants](https://tailscale.com/kb/1538/grants-syntax) are additive:
review the **entire** policy and run [policy tests](https://tailscale.com/kb/1337/policy-syntax)
for intended peers and denied ports and destinations before any live trial.
Keep actual policy, addresses and credentials out of this public repository.

```sh
python3 tools/check_microlink_policy.py 100.64.1.1 100.64.1.2:22 100.64.1.3:2222 < tests/microlink/grants.example.json
```

Use a fresh directory for each variant. Use the pinned ESP-IDF workspace above with its Python
environment (including PyYAML), `curl` and the regular managed dependency cache:

```sh
python3 tools/microlink.py --fetch
python3 tests/microlink/test_port.py
# With the host dependencies below, including cryptography via AsyncSSH:
cmake -S tests/microlink/tls -B build-ml-dates -GNinja -DPython3_EXECUTABLE="$(command -v python3)"
cmake --build build-ml-dates
ctest --test-dir build-ml-dates --output-on-failure
idf.py -B build-microlink -DAGENT_REMOTE_PROFILE=development -DAGENT_REMOTE_MICROLINK=ON system-update-bundle
# Opt-in, network-capable development image; packaging only, no flash or sign-in.
idf.py -B build-microlink-live -DAGENT_REMOTE_PROFILE=development -DAGENT_REMOTE_MICROLINK=ON \
  -DAGENT_REMOTE_MICROLINK_LIVE=ON system-update-bundle
python3 tests/verify_firmware_profiles.py build-production build-development \
  --microlink build-microlink --microlink-live build-microlink-live
```

The explicit fetch stores three SHA-256-pinned ZIPs in `.cache/microlink/`.
Configuration stages verified files under `build-microlink/stage-a/` without
fetching them or patching `managed_components/`. The adapter uses local
`override_path` dependencies. Constraints derived from `dependencies.lock`
prevent unrelated upgrades during re-resolution. The Stage A component manager
wrapper checks the resolved versions, registry hashes and local paths before
IDF loads the managed CMake files. Use a fresh directory rather than switching
profile, adding diagnostics or editing staged files. The probe identifies
itself as `1.5.2-ml-development`. Its certificate and packet-filter settings
are build requirements, **not** evidence of trusted time, runtime enforcement
or safe credential handling. Never enter credentials in Kconfig.

Run the five upstream security checks against that same tree with assertions
enabled and the host sanitizer runtime installed. On Apple Clang the upstream
harness uses a GCC-only warning flag and deprecated SDK declarations; the flags
below keep those host warnings visible. They do not apply to the S31 build.

```sh
port=build-microlink/stage-a
cc -std=gnu11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$port/components/microlink/src" tests/microlink/test_hostname.c -o build-microlink/test_hostname
build-microlink/test_hostname
flags=
if [ "$(uname)" = Darwin ]; then
  flags="-DLWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS=1 -Wno-error=unknown-warning-option -Wno-error=deprecated-declarations"
fi
cmake -S "$port/test/host" -B build-ml-host -DCMAKE_C_FLAGS="$flags" -DCJSON_DIR="$PWD/$port/components/espressif__cjson/cJSON" -DLWIP_INCLUDE_DIR="$IDF_PATH/components/lwip/lwip/src/include"
cmake --build build-ml-host --target test_wg_filter test_filter test_noise_aead test_crypto_kat_O2 test_crypto_kat_Os
UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir build-ml-host --output-on-failure --no-tests=error -R '^(wg_filter|packet_filter|noise_aead|crypto_kat_O2|crypto_kat_Os)$'
```

**Provenance and changes.** [The pins and transforms](tools/microlink.py)
are the source of truth. Do not refresh a mismatched digest automatically,
even if an upstream host merely repacks an archive.

- The [2.3.0 registry ZIP](https://components.espressif.com/components/camm2325/microlink/versions/2.3.0)
  (SHA-256 `e2b7a468de79202fee443bb400189ca07eca7651238594b20259d25384a9ba26`)
  contains the same 66 component files as
  [commit `b454b160`](https://github.com/CamM2325/microlink/tree/b454b160c47c33d2c59f0230964bfbda0a409945/components/microlink).
  The registry reserializes `idf_component.yml`; compare parsed YAML there and
  exact bytes everywhere else before patching. The host tests come from that
  same commit. Both the annotated tag and commit are **unsigned**. These pins
  detect changes, not author impersonation or compromised original sources.
- [Espressif cJSON 1.7.19~2](https://github.com/espressif/idf-extra-components/tree/1387cec28a9b40654be7892114bd7d26fcd3869c/cjson)
  includes [cJSON `b2890c8d`](https://github.com/DaveGamble/cJSON/tree/b2890c8d76bbb64e710585ebc0a917196b9c67e7),
  not the plain `v1.7.19` tag. Both compiled sources and their two headers
  match that gitlink's blobs. WireGuard and its reference crypto are bundled
  in MicroLink; no floating dependency checkout is needed.
- The port removes the plaintext key loader, reset and peer cache, imports
  borrowed keys during initialization, derives public keys with the pinned
  implementation and clears the client before free. The remaining hostname
  [copy](tests/microlink/ml_hostname.h) is bounded and clears any stale tail.
  No target diagnostic is relaxed by this port.
- **Redistribution hold:** retain the [additional notices](tests/microlink/NOTICE.txt)
  with the base firmware notices. Preserve MIT permissions and copyrights,
  BSD-3-Clause conditions and disclaimers in source and binary materials;
  do not imply endorsement. The embedded `wireguard_hmac` cites an adaptation
  of the [RFC 2104 appendix](https://www.rfc-editor.org/rfc/rfc2104.html).
  Confirm rights for the adapted sample or replace it before distribution.
  Permission to distribute the memo alone does not settle that question.

## Update and recovery

The [partition table](partitions.csv) has one normal application slot,
`main_app` (`ota_0`), and a separate retained `vibe_mode` image. An application
update replaces the normal slot; there is no second normal slot to switch back
to. `nvs` (app vault state), `sysmeta` (including shared Vibe settings) and
`ui_apps` are distinct partitions. An application bundle or Vibe base kit is
not a backup of settings or credentials.

1. **Before updating:** Confirm the device identity, running app and Vibe
   versions, partition layout and security configuration over trusted USB.
   Keep a known-good application backup or rollback bundle compatible with
   that specific device and layout, separately from the Vibe base kit. Check
   the candidate bundle's profile and compatibility before writing anything.
2. **Enter recovery deliberately:** Connect trusted USB and hold **AI during
   power-on** to enter retained Vibe Mode. Confirm that the recovery endpoint
   is the intended device before updating. The Vibe 0.5.0 recovery workflow
   described here requires **Secure Boot and flash encryption off**. Do not
   change security settings to force this procedure on a different device.
3. **Update or roll back the normal slot:** From `esp-mosaico-vibe/`, use
   `python3 mosaico.py iris system-update --help` for the pinned CLI's bundle
   arguments and select the intended device and verified bundle explicitly.
   After the update, check the normal app's version and expected profile.
   If the normal app fails to boot, re-enter retained Vibe Mode with AI at
   power-on and use the compatible known-good application bundle.
4. **Stop on uncertainty:** If recovery does not enumerate, the flash layout
   or security state differs, or no compatible backup is available, stop and
   inspect. Never blindly factory-restore, erase NVS, or retry a failed write.
   Do not assume existing vault data will be readable after an arbitrary
   downgrade. A lost vault passphrase is not recoverable; revoke device keys
   on each enrolled host.

Keep firmware bundles in local `build/` and recovery material in local
`recovery/`, outside Git. Neither Vibe recovery nor the normal app is approved
for privileged access in this configuration.

## Verification

Use the [host suite](#host-tests) and the [firmware profile checks](#firmware-profiles)
first. The following opt-in diagnostics are separate from ordinary firmware.
Use disposable data, trusted USB and a known-good rollback bundle. Record the
exact image/profile and whether the result came from the host, simulator,
disposable hardware peers or real S31 services; report these separately.

### Offline hardware test

To qualify the S31 without saving test records or connecting to any host,
build an opt-in development image in a third directory:

```sh
idf.py -B build-ram -DAGENT_REMOTE_PROFILE=development -DAGENT_REMOTE_RAM_TEST=ON system-update-bundle
python3 tests/verify_firmware_profiles.py build-production build-development --ram-test build-ram
```

Only the `-ram-development` variant runs the test once per boot. It first
checks the original vault derivation against independent reference values
for 12-, 64-, 65- and 128-byte binary passphrases. It then generates two
disposable Ed25519 keys, encrypts them in RAM, locks, checks a wrong password,
unlocks and verifies both identities through offline SSH import. No test data
is sent to NVS. Diagnostic images disable the normal vault UI. Read status from the
Vibe checkout using `python3 mosaico.py iris rpc 0x4152 1 --project ../agent_remote
--device-id DEVICE_ID --json`. Decode `response.payload_base64` as JSON.
The empty request cannot trigger work. A failure reports only its step.

Timings are microseconds. The reference checks are outside the reported
unlock time; generation and read/import totals cover both keys.
Heap measurements are system-wide free bytes during the worker interval,
not allocations attributable solely to cryptography. Stack minimum is free
bytes through the crypto work, before report formatting. This checks neither
entropy quality nor flash persistence, network access or server authentication.

### Disposable NVS test (writes flash)

Only on an authorized test board, use a fresh directory and verify the
rollback bundle before installing. Do not distribute this diagnostic.

```sh
idf.py -B build-nvs -DAGENT_REMOTE_PROFILE=development -DAGENT_REMOTE_NVS_TEST=ON system-update-bundle
python3 tests/verify_firmware_profiles.py build-production build-development --nvs-test build-nvs
```

The `-nvs-development` image uses a build-specific namespace on application
NVS, not `remote_vault` or Vibe settings. Read status with the RAM test
command above using method **2** instead of 1. Wait for a terminal result
before each Iris restart and confirm the same device with a new boot ID:

1. `staged`: eight synthetic records checked, one rotated and one forgotten.
   The final replacement stops before the selector write, not mid-flash.
2. `verified`: wrong password rejected, last committed records recovered,
   both encrypted snapshots and selector matched the recorded checksum,
   and only the three fixture blobs and their test receipt were removed.
3. `clean`: empty namespace persisted. Restore the verified prior firmware.

On failure, stop. Do not erase NVS or blindly repeat a write. Logical deletion
can leave old ciphertext and an empty namespace. The fixture password is
public test data. Never use this image for real credentials.

### Two-peer network qualification

Only the separate network diagnostic runs the two-peer qualification. Use a fresh
local build directory, `-DAGENT_REMOTE_PROFILE=development -DAGENT_REMOTE_NET_TEST=ON`
and `-DAGENT_REMOTE_NET_PEERS=/absolute/private/peers.json`. The JSON contains one
`address` (private IPv4), `ports` (two distinct integers in 49152–65535), and
`pins` (two distinct lowercase hex SHA-256 digests of SSH host key blobs), in
macOS then Linux order. Verify with `--net-test build-net` alongside the ordinary
profiles. Run `python3 tests/verify_ssh_flags.py build-net` in the activated IDF
environment before installation. This checks that the SSH client and socket
library agree on numeric addressing. The superseded `1.0.5-net-development`
build fails before opening TCP. Never distribute a diagnostic with lab metadata
or put it on the shared drive.

Use isolated, temporary `probe` test peers, not existing logins. An empty USB
RPC to `0x4152` method `3` returns status and, while armed, two disposable public
keys. Enroll each only on its matching peer. The Mac must handle a direct channel
to `127.0.0.1:48123` in memory; the guest must force a test responder **instead
of executing** the `hc connect` request. Both receive `one:<nonce>` then
`two:<nonce>` with independent fresh 32-digit lowercase hex challenges. Echo
each entire line prefixed by `mac:` or `linux:`. After input EOF, reply with
`mac:end` or `linux:end` and close. Terminate every line with LF.
The host test driver uses the same exchange on
loopback, accepting the two port/digest pairs on stdin after printing its keys.

With both peers ready, send the exact payload `run` once within ten minutes.
The board reads the protected Vibe network, checks for an on-subnet lease,
authenticates both pins and keys and requires both answers before the next round.
Read the same RPC without payload for results. No SSH identities are persisted.
Close the test peers and restore the verified ordinary image even on failure.
This checks transport, not real sessions or access to a provider.

### Isolated Herdr Core integration

The dashboard and this test use `hc` (Herdr Core
0.1.23, protocol generation 1), not the legacy Herdr terminal UI. Install the
CLI on the test machine before configuring the host build. With the same
Python and SSH dependencies as the transport tests, run:

```sh
cmake --build build-host --target test_herdr test_herdr_ssh test_desk
ctest --test-dir build-host --output-on-failure -R '^(herdr(_ssh)?|desk_hosts)$' --no-tests=error
```

`herdr_ssh` starts a temporary local Core with its own session, socket,
state, templates and home. Two `hc connect` channels run over a pinned
loopback-only SSH test server. No existing account login, server configuration
or provider is needed. A disposable test program reports status, receives a
reply, acknowledges an interrupt and starts once from a private template.
`herdr` uses synthetic protocol messages for failure cases, including
dropped acknowledgements, stale reviews and changes during confirmation.

`desk_hosts` connects the dashboard to two isolated local Cores with identically
named terminals at the same local address. It drops the first SSH connection
during reply review and checks that a stale confirmation cannot send to the
remaining terminal. A fresh confirmation must deliver once, even on a double
tap. This is a loopback check, not a Mac-to-Linux hardware test.

Unenrolled programs are view-only; unenrolled presets are hidden. Never treat a title, a
program's self-reported status or terminal output as proof of authorization.
Only trust a dedicated host with fixed programs and templates: Core re-reads
template files and cannot atomically check foreground identity at delivery.
These tests do not authorize enabling controls on a personal account.

### Isolated Hermes session integration

The dashboard's Hermes adapter borrows a
host-pinned SSH connection. Attach-only is the default; starting a gateway
requires a separate owner decision. A new interactive ticket is minted for each
WebSocket dial. An older owner without interactive support is single-profile.
A refused ticket never triggers a downgrade. No gateway listener is exposed by
the client.

Select a profile and public picker ID, not a title. The adapter reports a
possible live cap at 200, and marks a stored scan incomplete at a repeated
cursor, storage limit (512 physical rows per profile), or failed page. Narrow
the search on the server. The profile roster limit is 16. The optional second
pass distinguishes exclusion from the default picker from confirmed archive
metadata; an excluded row need not be hidden. A scoped capability refusal
never authorizes controls. A session may be readable but not resumable.

Only confirm an unchanged, fully reviewed action. Never submit a transcript,
voice input or approval by default. Unsupported, redacted or ambiguous prompts
must be handled on the computer. A receipt is not a completed turn. Preserve
only the volatile checkpoint on network loss while unlocked; discard it on
lock. Unknown delivery is never retried automatically.

`hermes_ssh` uses disposable loopback SSH/WebSocket peers, without running a
shell. For a comparison against an installed Hermes source checkout with its
own `venv`, run `HERMES_TEST_ROOT=/path/to/hermes-agent ctest --test-dir
build-host -V -R '^hermes_ssh$'`. This opt-in test seeds a temporary home and
queries the installed session authority, not a personal gateway. On macOS
it also requires `sandbox-exec` for the offline inventory subprocess.

## Models and agent sessions

**Ask a model** is unavailable when Hermes cannot attest the route of a
one-shot request. Its auxiliary client can select another model or provider.
There is no automatic switch to an agent, another host or an API key.

**Hermes:** in **Hosts → Services → Hermes → Set preset**, authorize the
exact profile for new CLI sessions, then attach. Without that preset, model
discovery is view-only. **New from preset → New CLI session** and
**Models → Hermes models** both require an explicit model choice. Clear any
session search and refresh the profile first. Owners that can't accept a
provider and model cannot start a session from the dashboard.
Loading models asks that profile for its configured catalog; the host may
contact providers for availability. Review host, profile, provider, model
and billing mode before starting a **new** CLI session. This sends no prompt
and never changes an existing job. Unknown billing, ambiguous identities,
reported exhaustion and unsupported credentials (including Claude.ai OAuth)
are not a reason to try another route. Use authorized API access for Claude.
The host controls subsequent agent turns, tools, fallback and actual costs.
A preset keeps the new session open for a separately confirmed reply. Its
review identifies the route at creation, not a guarantee of future billing.

**Standalone Codex:** use **Models → Connect Codex agent** on a paired
computer. No Hermes installation is needed. Use the unmodified Codex CLI
0.153.4 on macOS or Linux, signed in on the computer. Use a dedicated OS
account with no hooks, external tools, provider overrides or unrelated data.
Enter an absolute path to an isolated directory, not a home directory. Avoid
symlinks, nested mounts, secrets and sensitive files. Only approve workspaces
whose contents can be shared with the provider.

Choose **Run Codex agent**, cycle through the host's models and write a prompt.
Review all pages, including the ChatGPT plan or metered API-key mode. The
device requests one ephemeral thread, a fresh read-only workspace profile,
no execution environments, no command network and no tool approvals. It
rechecks the policy, model, provider and account mode before sending. For
ChatGPT it also checks that the reported account and plan haven't changed.
The client doesn't identify individual API keys to the device. This is a
coding agent, not offline chat. Provider access uses the host's network.
The device cannot verify upstream charges or enforce a spending limit.
The SSH host, client installation and sandbox must be trusted.

**Stop** requests interruption; wait for confirmation. A completed result
stays in memory after disconnect until you dismiss it in Models or lock the
device. After an expired catalog or unknown outcome, check the computer
before reconnecting. The device never replays a prompt.
Oversized or incompatible catalogs can close a connection. Use a smaller,
dedicated profile rather than broadening permissions.

## Dictating a reply

Connect a trusted Hermes gateway in **Hosts**. In a Herdr or Hermes reply
editor, tap **Dictate**. Check both the reply target and the computer and
profile that will transcribe the audio. **Next profile** cycles through other
connected, eligible profiles. Select **Use profile** only if you trust that
profile's transcription service: it may send audio to a cloud provider and
incur charges. No provider credentials are needed on the remote.

Hold **Hold to talk** for 0.3–15 seconds. Slide up to cancel. Lifting your
finger stops recording without uploading. **Back** discards the clip;
**Transcribe** sends it once over the selected SSH connection. Cancelling
after that cannot recall audio already received. The device discards
unsubmitted clips after 30 seconds and clears audio on lock, cancellation,
failure or completion. It does not save recordings to flash.

The transcript is appended to your editable draft. Use the keyboard if no
profile is available or the text exceeds 128 printable ASCII characters.
**OK** opens a review; verify the full target and text before tapping Send.
Dictation cannot choose a permission response.

## Workspace

Use Git with access to the Agent Remote and ESP-Mosaico repositories and all
recursive submodules, a POSIX shell, Python 3 and the ESP-IDF build prerequisites
for your platform. Prepare the pinned Vibe/Iris Python environment and export
`ESP_IRIS_PYTHON` to its interpreter before building bundles. Host testing also
needs CMake, a native C/C++ toolchain, `pkg-config`, libssh development files
(version 0.12.2 or later) and Python 3.10+ with AsyncSSH. QR generation needs
`uv` or Python with `segno==1.6.6`. The integration
sections describe optional Herdr and Hermes dependencies.

Clone into a fresh workspace. Set `AGENT_REMOTE_GIT_URL` to the authorized
clone URL for the private Agent Remote repository.

```sh
mkdir mosaico-workspace
cd mosaico-workspace
git clone "${AGENT_REMOTE_GIT_URL:?set the Agent Remote clone URL}" agent_remote
git clone https://github.com/esp-mosaico/esp-mosaico-vibe.git esp-mosaico-vibe
git -C esp-mosaico-vibe checkout --detach ecaaed5d4f4e6f9767f5d0178b8c1a479f02e631
git -C esp-mosaico-vibe submodule update --init --recursive

git clone https://github.com/espressif/esp-idf.git esp-idf
git -C esp-idf checkout --detach 7b9cc1ac79f865983f59bb8ff3ff43eb74ff1dbe
git -C esp-idf submodule update --init --recursive
(cd esp-idf && ./install.sh esp32s31)
. ./esp-idf/export.sh
cd agent_remote
```

Select the Agent Remote `1.5.2` source revision you intend to build; record its
commit with your artifacts. The expected workspace revisions are:

| Checkout | Revision |
| --- | --- |
| `esp-mosaico-vibe` (ESP-Mosaico) | `ecaaed5d4f4e6f9767f5d0178b8c1a479f02e631` |
| `esp-mosaico-vibe/submodule/esp-mosaico-utils` | `180e78f8b24cf1180232725e32ebeae0a4e99e80` |
| `esp-mosaico-vibe/submodule/esp-mosaico-bsp` | `6077c56952df6faa41f6625a05714333d253275f` |
| `esp-idf` (6.2) | `7b9cc1ac79f865983f59bb8ff3ff43eb74ff1dbe` |

Use the listed Vibe submodule revisions and the Iris checkout nested under
Utils; do not substitute floating branch heads. The build consumes those
paths via [CMakeLists.txt](CMakeLists.txt) and the
[component manifest](main/idf_component.yml). Keep managed dependencies pinned
by [dependencies.lock](dependencies.lock). Build resolution populates the
managed components; do not edit them in place.

### Simulator

Run the Vibe CLI from `../esp-mosaico-vibe/` with `--project ../agent_remote`
for project commands. After installing the managed components:

```sh
(cd ../esp-mosaico-vibe && python3 mosaico.py project sim --project ../agent_remote --headless --duration 3)
```

Use `--interactive` instead of `--headless --duration 3` to drive the
native simulator. **SIM** is an isolated sample workspace, not a live host.
Tap a card for output, use the arrows to page, and review before simulating
a reply, preset start or interrupt. The simulator unlock word is `demo`;
never enter a real secret. Restart to reset the samples. Set
`AGENT_REMOTE_SIM=offline` or `AGENT_REMOTE_SIM=empty` for other states.

For the private canvas scenario, use the host test prerequisites below and a
separate simulator build directory. This exercises the shared desk and GSP
renderer with a disposable in-memory vault, synthetic clock status and a
nonfunctional QR. Do not use real account information.

```sh
AGENT_REMOTE_SIM=login python3 managed_components/espressif__esp-gsp/tools/sim_bridge/run.py \
  --project components/app_remote/host --build-dir build-sim-login --scenario tests/host/login.json
```

### Host tests

With the pinned ESP-IDF active and libssh, CMake and AsyncSSH installed:

```sh
# After staging MicroLink above, include the pinned registration and peer parser:
cmake -S tests/host -B build-host -DCMAKE_BUILD_TYPE=Release \
  -DVPN_CJSON_DIR="$PWD/build-microlink/stage-a/components/espressif__cjson/cJSON"
cmake --build build-host
ctest --test-dir build-host --output-on-failure -R '^(remote|public_capture|vault|microlink|vpn_.*|transport|ram|persistence|network|network_config|wifi_dns|scan|pair_tool|pairing|herdr|herdr_ssh|gateway|gateway_stream|catalog|sessions|hermes_ssh|desk|desk_hosts|desk_vpn|desk_herdr|desk_hermes|voice|transcribe|models|codex|codex_policy|desk_codex)$' --no-tests=error
```

## Source map

- [`app_config`](components/app_config): device-side shared configuration reads from Vibe Mode.
- [`app_wifi`](components/app_wifi): protected station connectivity, local name resolution and subnet checks.
- [`app_scan`](components/app_scan): on-demand left-camera QR capture for host enrollment.
- [`app_vault`](components/app_vault): encrypted, application-private SSH identities.
- [`app_ssh`](components/app_ssh): pinned, public-key-only client transport.
- [`app_voice`](components/app_voice): hold-only microphone capture and filtered mono WAV.
- [`app_protocol`](components/app_protocol): bounded session state, target checks and lock policy.
- [`app_remote`](components/app_remote): portable UI behavior and private controller state.
- [`app_display`](components/app_display): BSP-to-GSP display and optional touch policy.
- [`main`](main): device startup and dependency composition only.
- [Desktop adapter](components/app_remote/host): separate CMake build using the
  same controller; excluded from the ESP32 build.
- [Authored scene](components/app_remote/ui/main.json): generated bindings and bundles stay in the build.
- [Pairing helper](tools/pair_host.py), [host tests](tests/host), and
  [quality tooling](tools/quality): enrollment, verification and contribution tools.

`project sim` discovers a unique scene under `components/*/ui/main.json` (or the
older root `ui/main.json`). With multiple scenes, select one using `--scene PATH`,
relative to the project. This previews only that scene; omit `--scene` to run the
PC backend and its compiled application behavior.

The display and controller use ESP-GSP. The vault uses PSA Crypto and application
NVS; the transport uses libssh. The dashboard uses the portable protocol
component. Public headers live in `include/`; private state stays
in implementation files. Refer to public headers for module contracts and to
component READMEs, where present, for additional usage and lifecycle details.

Ordinary profiles read saved Wi-Fi settings only on explicit connection. Vibe Mode's
`sysmeta/shared` is common to other applications. Never put SSH identities,
passphrases or provider tokens there. Keep host-side Gateway diagnostics on
private local storage rather than a shared project directory.

### Credential storage

Use the vault from one worker, never from the display thread. Before creating
identities or writing records on S31, establish an active hardware entropy
source. A 12–128 byte passphrase wraps a random vault key using PBKDF2-HMAC-SHA256
(600,000 rounds) and AES-256-GCM. S31 acceleration preserves the v1 format
and work factor; no migration or re-enrollment is needed. Each attempt
computes its own keyed hash states and clears them before returning.
Unlock consumes the mutable passphrase.
Call `app_vault_close` at lock; separately close live SSH sessions for hard lock.
The vault holds up to eight host identities. Read callbacks borrow a verified
identity only for the duration of the call. Do not retain or log it.

The `remote_vault` namespace is private to the application NVS partition.
Updates authenticate an inactive snapshot before switching the active selector.
If saving fails, check the current state rather than automatically retrying.
A failed first creation may be retried explicitly; existing vaults cannot be
reset by creating another one. No automatic fallback to old identities.
Forgetting is not secure flash erasure or host-side revocation. Revoke keys
on each host after loss or suspected compromise. This development firmware
does not prevent physical flash rollback or replacement of the application.

When adding behavior, keep `main` as a composition root. Add cohesive `app_*`
components only for independent responsibilities, declare public/private CMake
dependencies explicitly, and keep the graph acyclic. Avoid cross-module globals;
pass handles, context and value snapshots. Keep each public API comment within
three lines, describing its purpose and key preconditions/results. Put detailed
ownership, lifecycle, threading and timeout contracts in the component README;
document units and ranges beside fields.
Third-party dependencies retain upstream names. Pins and workspace overrides live
in `main/idf_component.yml` and the root CMake configuration. Apply local patches
in a dedicated dependency checkout and select it with `override_path`; never edit
`managed_components/` in place.

This checkout already registers the Iris `idf.py` extension from the pinned
Utils submodule. If the extension is missing, check the recursive checkout
and manifest paths before reconfiguring; do not patch a generated component.

Git, editor and hook entry files stay at the root; format rules, project policy
and setup instructions live in `tools/quality/`. See the
[quality setup guide](tools/quality/README.md) to enable Git hooks.
The `tools/quality/policy.json` prefix rule checks local application component names.
Architecture and API semantics also require code review; formatter/static-analysis
success alone does not establish those contracts.

## Roadmap

**First: qualify the current local release.** Put the S31 and dedicated test
computers on a controlled network with a shared on-link IPv4 subnet. Exercise
real Herdr and Hermes attach, recovery after disconnect, target review and
service actions under least-privilege accounts. Qualify dictation, explicit
provider calls and their receipts, battery/idle behavior, and lock/wake on
both power sources. Recheck both firmware profiles and rehearse recovery
with the matching single-slot application backup.

**Private networking has six ordered gates.** MicroLink is not shipped or
device- or service-qualified. A phone may not share its VPN with hotspot clients.

1. **Port and provenance:** Stage A established the repeatable development-only
   link probe. Resolve the redistribution hold before release.
2. **Vault and lock:** Stage B exercises identity lifetime,
   teardown and explicit resume offline. Confirm these on hardware before use.
3. **Tunnel-bound SSH, TLS clock and least privilege:** Stage C
   exercises these controls offline. Actual routing, certificate handling on the
   board and effective live grants remain unqualified.
4. **Private QR UI:** [Stage D](#microlink-stage-d) adds browser approval,
   connection management and explicit pinned peer selection to a separate
   development build. Verify the private display boundary on the device before
   any real enrollment.
5. **Resources and direct/relay:** Measure memory, latency and power on
   hardware; separately qualify direct and relayed connectivity and failure
   behavior.
6. **Hotspot end to end:** Prove the S31 can establish its own private path
   on a phone hotspot and use a real test service. Do not depend on VPN
   forwarding by the phone.

**Hard gate before privileged use:** Establish authenticated, signed firmware,
UI bundles and recovery with anti-downgrade protection. Qualify the intended
secure boot, encrypted storage and authorized recovery lifecycle together.
Passing a connectivity gate, or building the `production` profile, does not
satisfy this requirement.
