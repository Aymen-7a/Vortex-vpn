#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum vortex_ovpn_failure {
    VORTEX_OVPN_INVALID_PROFILE = 1,
    VORTEX_OVPN_LOCAL_CREDENTIALS,
    VORTEX_OVPN_AUTH_REJECTED,
    VORTEX_OVPN_TLS_VERIFICATION,
    VORTEX_OVPN_CONNECT_TIMEOUT,
    VORTEX_OVPN_NATIVE_SESSION
};

void vortex_ovpn_run(uintptr_t handle, const char *profile, const char *host, int port,
                     const char *proto, const char *user, const char *password, int client_cert);
#ifdef __cplusplus
}
#endif
