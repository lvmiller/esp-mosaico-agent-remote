"""Check both packaged S31 images in an activated ESP-IDF environment."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "esp-mosaico-vibe/submodule/esp-mosaico-utils"
                       / "ESP-Iris/components/esp_iris/tools"))
from iris_gateway.firmware import inspect_firmware_image
from iris_gateway.system_update import load_system_update_bundle

# Approved 4 KiB partition-table sector, not the base-only Vibe recovery layout.
RETAINED_LAYOUT = "3c26b245870110b955f490e07fe047309b44b098c5adce18a449b1010bb2fd12"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def verify_vpn_components(build):
    # WireGuard's TAI64N replay floor must survive reboot. Pin the exact
    # reviewed provider AND its imports, not a blanket NVS exception.
    platform = build / "stage-a/components/microlink/components/wireguard_lwip/src/wireguard-platform-esp32.c"
    require(hashlib.sha256(platform.read_bytes()).hexdigest() ==
            "60fc8a6ca220b0c50273798e8f2c055ed2b1d6c2c6f837ad916a8933e72c8986",
            "Review the WireGuard timestamp provider before changing it")
    expected = {("microlink", "wireguard-platform-esp32.c.obj", "nvs_" + op)
                for op in ("open", "get_u64", "set_u64", "commit", "close")}
    actual = set()
    for name in ("microlink", "microlink_port"):
        archive = build / "esp-idf" / name / f"lib{name}.a"
        imports = subprocess.check_output(["riscv32-esp-elf-nm", "-A", "-u", archive], text=True)
        if name == "microlink":
            for unit in ("ml_coord_tls", "ml_derp"):
                calls = {line.split()[-1] for line in imports.splitlines() if f":{unit}.c.obj:" in line}
                required = {"vpn_clock_ready", "mbedtls_ssl_set_hostname", "esp_crt_bundle_attach",
                            "mbedtls_ssl_handshake", "mbedtls_ssl_conf_authmode", "mbedtls_ssl_get_verify_result"}
                require(required <= calls, f"{unit}: missing TLS controls: {required - calls}")
            members = set(subprocess.check_output(["riscv32-esp-elf-ar", "t", archive], text=True).splitlines())
            excluded = {f"ml_{unit}.c.obj" for unit in ("tcp", "stun", "config_httpd", "ota", "nat66")}
            require(not members & excluded, f"Unexpected MicroLink code: {members & excluded}")
        for line in imports.splitlines():
            if line and line.split()[-1].startswith(("nvs_", "ml_peer_nvs_")):
                actual.add((name, line.rsplit(":", 2)[-2], line.split()[-1]))
    require(actual == expected, f"Unexpected MicroLink storage imports: {sorted(actual ^ expected)}")


def verify(build, profile, *, ram_test=False, nvs_test=False, net_test=False, microlink=False, ml_live=False):
    config = json.loads((build / "config/sdkconfig.json").read_text())
    for setting in ("TRANSPORT_USB", "DATA_LINK", "SYSTEM_INVENTORY", "OTA_DEFAULT_VIA_RECOVERY"):
        require(config[f"ESP_IRIS_{setting}"], f"{profile}: missing {setting}")
    for setting in ("TRANSPORT_TCP", "TRANSPORT_UART", "TRANSPORT_USB_SERIAL_JTAG", "OTA", "SYSTEM_UPDATE"):
        require(not config[f"ESP_IRIS_{setting}"], f"{profile}: unexpected {setting}")

    elf = build / "agent_remote.elf"
    bundle = load_system_update_bundle(build / "agent_remote-system-update.irisfw")
    targets = {c.kind.name: c.target_offset for c in bundle.components}
    expected_targets = {"PARTITION_TABLE": 0x8000, "APPLICATION": 0x210000, "DATA": 0xF00000}
    require(len(bundle.components) == 3 and targets == expected_targets, f"{profile}: unexpected flash targets")
    require(bundle.target_layout_sha256 == RETAINED_LAYOUT, f"{profile}: unexpected partition layout")
    parts = {c.kind.name: c for c in bundle.components}
    image = inspect_firmware_image(parts["APPLICATION"].data)
    require(image.elf_sha256 == hashlib.sha256(elf.read_bytes()).hexdigest(), f"{profile}: wrong ELF for bundle")
    require(image.project_name == "agent_remote" and image.version.endswith("-" + profile), f"{profile}: wrong image")
    require(bundle.manifest["release"] == image.version, f"{profile}: release label does not identify image")
    require(("-ram-" in image.version) == ram_test, f"{profile}: wrong RAM test label")
    require(("-nvs-" in image.version) == nvs_test, f"{profile}: wrong NVS test label")
    require(("-net-" in image.version) == net_test, f"{profile}: wrong network test label")
    require(("-ml-" in image.version) == microlink, f"{profile}: wrong MicroLink label")
    if microlink:
        label = "1.5.2-ml-live-development" if ml_live else "1.5.2-ml-development"
        require(image.version == label, f"Expected {label}, got {image.version}")
    app = parts["APPLICATION"].data
    spaces = set(re.findall(rb"arvt_[0-9a-f]{10}\0", app))
    require(len(spaces) == int(nvs_test) and (b"remote_vault\0" in app) != nvs_test,
            f"{profile}: unsafe vault namespace selection")

    nm = subprocess.check_output(["riscv32-esp-elf-nm", "--defined-only", elf], text=True)
    symbols = {line.split()[-1] for line in nm.splitlines() if line.strip()}
    client = {name for name in symbols if name.startswith("microlink_")}
    lifecycle = {"vpn_begin", "vpn_result", "vpn_invalidate", "vpn_allowed", "vpn_unlock", "vpn_logout",
                 "vpn_forget", "vpn_lock", "vpn_block", "vpn_device", "app_vault_vpn_take", "app_vault_vpn_save",
                 "vpn_clock_ready", "vpn_confirm_time", "vpn_route_begin", "vpn_route_step", "vpn_route_close",
                 "vpn_netif_claim", "vpn_post_request", "app_vault_slot_version", "app_ssh_start_fd", "app_ssh_abort"}
    require((b"vpn_identity\0" in app) == microlink, f"{profile}: wrong VPN storage boundary")
    require(symbols & lifecycle == (lifecycle if microlink else set()), f"{profile}: wrong VPN lifecycle linkage")
    interactive = {"vpn_live_start", "vpn_live_read", "vpn_live_peer", "vpn_control_poll", "vpn_control_code",
                   "vpn_control_attach", "vpn_control_lock", "desk_set_vpn", "desk_drop_vpn", "app_wifi_ready"}
    unexpected = (symbols & interactive) ^ (interactive if ml_live else set())
    require(not unexpected, f"{profile}: wrong enrollment boundary: {sorted(unexpected)}")
    require(b"SIMULATED LOGIN" not in app and (not ml_live or b"Login URL: %s" not in app),
            "Unsafe login diagnostics or simulator data")
    if microlink:
        api = {"microlink_" + entry for entry in (
            "init", "start", "stop", "destroy", "is_connected", "resolve")}
        require(("microlink_get_auth_url" in client) != ml_live, "Wrong login URL access boundary")
        require(profile == "development" and config["IDF_TARGET"] == "esp32s31" and api <= client,
                f"Wrong MicroLink probe target or missing symbols: {api - client}")
        require("__wrap_microlink_start" not in symbols, "Offline MicroLink start interlock bypassed")
        verify_vpn_components(build)
        require(not any(s.startswith(("microlink_tcp_", "ml_stun_")) for s in symbols)
                and b"stun.l.google.com" not in app, "Unexpected MicroLink TCP or STUN path")
        require(all(config.get("MBEDTLS_" + key) for key in ("HAVE_TIME", "HAVE_TIME_DATE", "CERTIFICATE_BUNDLE")),
                "MicroLink requires certificate dates and a trusted CA bundle")
        require(not any(s.startswith("ml_peer_nvs_") for s in symbols), "Persistent MicroLink peers")
        require(all(config.get("ML_" + key) for key in (
            "CTRL_TLS", "CTRL_TLS_VERIFY_CERT", "DERP_VERIFY_CERT", "PACKET_FILTER_ENFORCE", "LOG_LEVEL_DEFAULT"))
            and not any(config.get("ML_" + key) for key in (
                "ENABLE_CONFIG_HTTPD", "ENABLE_CELLULAR", "SUBNET_ROUTER", "ROUTER_IPV6", "ZERO_COPY_WG", "OTA_ROLLBACK",
                "TAILSCALE_AUTH_KEY", "WIFI_PASSWORD", "WIFI_SSID", "PRIORITY_PEER_IP")), "Unsafe MicroLink settings")
    else:
        require(not client and not any(key.startswith("ML_") for key in config),
                f"{profile}: unexpected MicroLink component")
    required = {"esp_iris_boot_probe", "iris_ota_support_start", "esp_iris_platform_select_recovery_target"}
    require(required <= symbols, f"{profile}: missing USB recovery support: {required - symbols}")
    capture = {"esp_iris_screen_register", "iris_screen_mirror_attach", "__wrap_esp_display_presenter_submit_buffer"}
    capture.add("__wrap_esp_iris_screen_register")
    capture.add("remote_panel_status")
    require("app_remote_create" in symbols and "remote_apply" in symbols,
            f"{profile}: dashboard controller missing")
    require(b"Studio Mac\\0" not in app and b"AGENT_REMOTE_SIM\\0" not in app,
            f"{profile}: simulation fixtures linked into device firmware")
    expected = capture if profile == "development" else set()
    require(symbols & capture == expected, f"{profile}: unexpected capture backend: {symbols & capture}")
    touch = {"esp_gsp_inject_touch", "factory_input_register", "mosaico_iris_display_input_register"}
    require(not symbols.intersection(touch), f"{profile}: remote touch adapter linked")
    diagnostic = {"ram_test_start", "ram_test_run"}
    require(symbols & diagnostic == (diagnostic if ram_test else set()), f"{profile}: wrong RAM test linkage")
    nvs = {"nvs_test_start", "nvs_test_stage", "nvs_test_verify", "app_vault_nvs_name"}
    require(symbols & nvs == (nvs if nvs_test else set()), f"{profile}: wrong NVS test linkage")
    net = {"net_test_start", "net_test_run"}
    require(symbols & net == (net if net_test else set()), f"{profile}: wrong network test linkage")
    dashboard = not (ram_test or nvs_test or net_test)
    live = {"desk_step", "desk_herdr", "desk_hermes", "gateway_step", "herdr_ssh_step",
            "desk_codex_open", "desk_codex_step", "cx_start", "cx_thread_valid",
            "app_voice_mic", "gateway_transcribe", "gateway_transcribe_step", "desk_voice_step"}
    require(symbols & live == (live if dashboard else set()), f"{profile}: incorrect live dashboard linkage")
    radio = {"app_wifi_start", "app_wifi_wait_local", "app_wifi_stop"}
    require(symbols & radio == (radio if net_test or dashboard else set()), f"{profile}: wrong Wi-Fi linkage")
    if net_test or dashboard:
        require(config["ESP_WIFI_ENABLED"] and not config["ESP_WIFI_NVS_ENABLED"]
                and not config["ESP_PHY_CALIBRATION_AND_DATA_STORAGE"] and not config["LWIP_DHCP_RESTORE_LAST_IP"],
                "Do not persist Wi-Fi settings, radio calibration or DHCP state")
    if ram_test or nvs_test or net_test:
        require(profile == "development" and config["IDF_TARGET"] == "esp32s31"
                and config["SOC_RNG_CLOCK_IS_INDEPENDENT"] and not config.get("ESP_BRINGUP_BYPASS_RANDOM_SETTING")
                and "mbedtls_psa_external_get_random" in symbols, "Unexpected diagnostic random source")
    print(f"{image.version}: verified packaged image, capture policy and recovery")
    return parts["DATA"].sha256


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("production", type=Path)
    parser.add_argument("development", type=Path)
    parser.add_argument("--ram-test", type=Path, help="Separately built RAM-only development image")
    parser.add_argument("--nvs-test", type=Path, help="Separately built persistent test image")
    parser.add_argument("--net-test", type=Path, help="Private two-peer development image")
    parser.add_argument("--microlink", type=Path, help="Offline MicroLink vault and lifecycle probe")
    parser.add_argument("--microlink-live", type=Path, help="Opt-in interactive development build")
    args = parser.parse_args()
    production = verify(args.production, "production")
    development = verify(args.development, "development")
    require(production == development, "Profiles must use the same UI resources")
    if args.microlink:
        probe = verify(args.microlink, "development", microlink=True)
        require(probe == development, "MicroLink must not change the display resources")
    if args.microlink_live:
        interactive = verify(args.microlink_live, "development", microlink=True, ml_live=True)
        require(interactive == development, "Interactive build changed the shared UI resources")
    if args.ram_test:
        ram = verify(args.ram_test, "development", ram_test=True)
        require(ram == development, "RAM test must not change the display resources")
    if args.nvs_test:
        nvs = verify(args.nvs_test, "development", nvs_test=True)
        require(nvs == development, "NVS test must not change the display resources")
    if args.net_test:
        net = verify(args.net_test, "development", net_test=True)
        require(net == development, "Network test must not change the display resources")
