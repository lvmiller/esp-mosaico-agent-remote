idf_component_register(SRCS "app_ssh.c" "gateway_stream.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES david-cermak__libssh lwip mbedtls)

idf_build_get_property(microlink AGENT_REMOTE_MICROLINK)
if(microlink)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE AGENT_REMOTE_MICROLINK=1)
endif()

# The feasibility image has no enrolled hosts yet. Keep every transport entry
# point through section GC so link failures and flash costs are visible now.
foreach(entry generate clear_keypair start connect_step exec forward pump stream_free free)
    target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--require-defined=app_ssh_${entry}")
endforeach()
