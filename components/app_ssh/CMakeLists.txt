idf_component_register(SRCS "app_ssh.c" "gateway_stream.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES david-cermak__libssh lwip mbedtls)

# The feasibility image has no enrolled hosts yet. Keep every transport entry
# point through section GC so link failures and flash costs are visible now.
foreach(entry generate clear_keypair start connect_step exec forward pump stream_free free)
    target_link_options(${COMPONENT_LIB} INTERFACE "LINKER:--require-defined=app_ssh_${entry}")
endforeach()
