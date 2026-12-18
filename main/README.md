# main: device composition root

Initializes application storage, starts USB recovery support, initializes the SSH
library, loads the UI bundle, prepares the display, starts GSP and attaches the
controller. Development builds attach the USB screen mirror until the first
private screen; production builds omit it. Neither profile registers remote touch, provisions
network access or enrolls keys at boot.
The separate opt-in RAM test build starts its test worker after the controller.
Only that build links `tests/ram` and registers the read-only result RPC.
The separately opted-in interactive MicroLink image adds Tailscale under Hosts.
Unlock alone never starts it. The ordinary images and offline probe have no
Tailscale login controls. See the [image and trust boundaries](../README.md#microlink-stage-d).

Private dependencies: `app_display`, `app_remote`, `app_ssh`, `app_vault`, Iris,
Recovery, bundle loading, NVS, logging and (development only) the GSP screen
adapter. Shared product/platform
components retain their names. Central dependency pins/overrides live in
`idf_component.yml`.

ESP-IDF invokes `app_main()` once in task context; it takes no parameters and
returns after startup. Its private composition context retains only owned opaque
handles; UI/controller lifetime extends until reboot.
Application storage, bundle or display initialization failure leaves recovery reachable;
other unrecoverable initialization errors use ESP-IDF's error-check policy.
Build/run the project through the workspace launcher described in the root README.
