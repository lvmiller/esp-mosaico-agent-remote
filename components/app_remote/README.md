# Agent Remote dashboard

`app_remote_create(ui, port, &controller)` borrows a live GSP instance and a
platform port for their entire lifetime. One controller owns the event callback
and a 100 ms timer. Serialize creation and teardown. Stop dispatch before
`app_remote_destroy(&controller)`. On the board the controller lives until reboot.

The overview shows three jobs per page, with review requests first. Sessions
keeps the source order. Select a card for details and page through output.
Reply opens the local editor; OK opens review, not Send. Back edits the reply.
A changed target or expired snapshot cannot be acted on. Missing permissions,
partial history and unverified model routes are view-only.

Use the desktop simulator without `--scene` to run the shared C controller.
Only `host/` supplies sample data and a simulated action handler. Lock clears
that workspace; type `demo` to reload samples. Do not enter personal data.
The optional `AGENT_REMOTE_SIM` values `offline`, `empty`, `failed` and
`unknown` exercise disconnected, empty and interrupted delivery flows.
`idle` advances the simulator clock by five minutes after two seconds to
exercise wake-only input and anonymous notification counts. `idle-ai` also
simulates a short AI press once the display has turned off. Use these with
`tests/host/sleep.json` and `tests/host/sleep-ai.json`, respectively.
`idle-retry` runs the AI scenario with the first off and on commands failing;
a second simulated press is needed to wake the locked display.

Ordinary firmware starts locked. Stop active development mirroring first.
Creating a vault takes two matching entries and never replaces an existing one.
The worker consumes and clears the passphrase and owns the open vault until lock.
Use Hosts to enroll an SSH public key and connect Herdr or Hermes. Sessions
includes profile search and transcript pages. Controls are scoped to the chosen
service; reviewed actions are real on the device, never in the sample workspace.
Lock during an attempt dismisses its result; it cannot undo an already submitted
write. Diagnostic builds have no unlock controls. After five minutes without
input the display turns off, even when already locked. The first tap or AI
press wakes only the lock screen. Manual lock closes SSH and Wi-Fi.

Only the [interactive development image](../../README.md#microlink-stage-d)
adds **Hosts → Tailscale**. Its login QR is private, unlike the SSH public key.
Back or lock removes it. A phone browser handles approval. The native `login`
scenario uses a nonfunctional code, not a real authorization URL.
