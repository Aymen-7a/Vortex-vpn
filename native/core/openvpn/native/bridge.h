#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum VortexOpenVPNEvent {
    VORTEX_DISCONNECTED,
    VORTEX_CONNECTED,
    VORTEX_RECONNECTING,
    VORTEX_CONFIG_ERROR,
    VORTEX_CREDENTIALS_REQUIRED,
    VORTEX_AUTH_FAILED,
    VORTEX_TLS_FAILED,
    VORTEX_TIMEOUT,
    VORTEX_TRANSPORT_ERROR,
    VORTEX_TUN_FAILED,
    VORTEX_PROTECT_FAILED
};

// Blocking. All arguments remain owned by the caller until this call returns.
void vortex_ovpn_run(uintptr_t handle, const char *profile, const char *host, int port,
                     const char *proto, const char *user, const char *pass, int client_cert);

// Implemented by Go. Attach transfers ownership of a packet-oriented file
// descriptor to OpenVPN. Both comma-separated lists are borrowed, read-only.
int vortexAttach(uintptr_t handle, char *addresses, char *resolvers, int mtu);
int vortexProtect(uintptr_t handle, int fd);
int vortexStopped(uintptr_t handle);
void vortexEvent(uintptr_t handle, int reason);

#ifdef __cplusplus
}
#endif
