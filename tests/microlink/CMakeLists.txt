idf_component_register(SRCS "vpn_session.c" "vpn_device.c" INCLUDE_DIRS "."
    REQUIRES app_vault PRIV_REQUIRES microlink)

# Resolve the proposed client surface at final link, without a startup hook.
foreach(entry init start stop destroy get_auth_url is_connected resolve tcp_connect tcp_send tcp_recv tcp_is_connected tcp_close)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--require-defined=microlink_${entry}")
endforeach()
# Link the complete upstream start path for compatibility, but make any
# reference from the app fail to link. No __wrap_microlink_start is provided.
target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=microlink_start")
foreach(entry begin result invalidate allowed logout forget)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--require-defined=vpn_${entry}")
endforeach()
