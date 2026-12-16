#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void vortex_ovpn_run(uintptr_t handle, const char *profile, const char *host, int port,
                     const char *proto, const char *user, const char *password, int client_cert);
#ifdef __cplusplus
}
#endif
