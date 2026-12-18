idf_component_register(SRCS "vpn_session.c" "vpn_device.c" "vpn_route.c" INCLUDE_DIRS "."
    REQUIRES app_vault app_ssh PRIV_REQUIRES microlink lwip espressif__cjson)
target_compile_definitions(${COMPONENT_LIB} PRIVATE AGENT_REMOTE_MICROLINK=1)

# Keep the same upstream surface checked in both development variants.
foreach(entry init start stop destroy is_connected resolve)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--require-defined=microlink_${entry}")
endforeach()
idf_build_get_property(ml_live AGENT_REMOTE_MICROLINK_LIVE)
if(ml_live)
    target_sources(${COMPONENT_LIB} PRIVATE "vpn_live.c")
else()
    # The offline probe cannot start: there is deliberately no wrapper.
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=microlink_start"
                        "-Wl,--require-defined=microlink_get_auth_url")
endif()
foreach(entry begin result invalidate allowed logout forget confirm_time route_begin route_step route_close)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--require-defined=vpn_${entry}")
endforeach()
