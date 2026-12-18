idf_component_register()

# Resolve the proposed client surface at final link, without a startup hook.
foreach(entry init start stop destroy get_auth_url is_connected resolve tcp_connect tcp_send tcp_recv tcp_is_connected tcp_close)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--require-defined=microlink_${entry}")
endforeach()
