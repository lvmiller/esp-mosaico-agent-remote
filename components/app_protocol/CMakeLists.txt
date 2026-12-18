idf_component_register(SRCS "remote.c" "herdr.c" "herdr_ssh.c" "rpc_json.c"
    "gateway_auth.c" "gateway.c" "transcribe.c" "hermes.c" "hermes_sessions.c" "hermes_control.c"
    "models.c" "codex.c" "codex_policy.c" "desk_codex.c"
    "desk.c" "desk_hosts.c" "desk_links.c" "desk_herdr.c" "desk_hermes.c" "desk_voice.c"
    INCLUDE_DIRS "include"
    REQUIRES app_ssh app_vault app_voice app_scan
    PRIV_REQUIRES mbedtls lwip)
idf_build_get_property(ml_live AGENT_REMOTE_MICROLINK_LIVE)
if(ml_live)
    target_sources(${COMPONENT_LIB} PRIVATE "desk_vpn.c")
endif()
