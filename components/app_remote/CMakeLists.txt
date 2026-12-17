idf_component_register(SRCS "app_remote.c" "render.c" "unlock_preview.c" "public_qr.c"
    INCLUDE_DIRS "include"
    REQUIRES esp-gsp app_protocol
    PRIV_REQUIRES lvgl)
include("${MOSAICO_UTILS_ROOT}/mosaico-tools/cmake/gsp_bundle.cmake")
mosaico_gsp_add_ui_bundle(${COMPONENT_LIB} "ui/main.json")
