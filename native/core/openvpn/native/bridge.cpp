// The profile and credentials live only inside the core. Never forward library
// diagnostics (which can include certificates, user names and remote addresses).
#include <openvpn/io/io.hpp>
#include <client/ovpncli.hpp>
#include "../bridge.h"

extern "C" {
int vortexProtect(uintptr_t, int);
int vortexAttach(uintptr_t, const char *, const char *, int);
void vortexConnected(uintptr_t, int);
int vortexStopped(uintptr_t);
}

namespace {
using namespace openvpn::ClientAPI;

class Client final : public OpenVPNClient {
    uintptr_t handle;
    std::string addresses;
    std::string resolvers;
    int mtu = 1500;

public:
    explicit Client(uintptr_t handle) : handle(handle) {}

    bool socket_protect(openvpn_io::detail::socket_type fd, std::string, bool) override {
        return vortexProtect(handle, fd);
    }

    bool tun_builder_new() override {
        addresses.clear();
        resolvers.clear();
        mtu = 1500;
        return true;
    }
    bool tun_builder_add_address(const std::string &ip, int, const std::string &, bool, bool) override {
        addresses += ip + " ";
        return true;
    }
    bool tun_builder_set_mtu(int value) override {
        mtu = value;
        return true;
    }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        for (const auto &[priority, server] : dns.servers) {
            for (const auto &entry : server.addresses) {
                if (entry.port == 0 || entry.port == 53)
                    resolvers += entry.address + " ";
            }
        }
        return true;
    }
    // Xray selects this outbound per flow. Never alter the Android routing
    // table or allow a pushed exclusion to send traffic outside the tunnel.
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_reroute_gw(bool, bool, unsigned) override { return true; }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_persist() override { return false; }
    int tun_builder_establish() override {
        return vortexAttach(handle, addresses.c_str(), resolvers.c_str(), mtu);
    }
    void tun_builder_teardown(bool) override { vortexConnected(handle, false); }

    void event(const Event &ev) override {
        if (ev.name == "CONNECTED" && !ev.error)
            vortexConnected(handle, true);
        else if (ev.fatal || ev.name == "RECONNECTING" || ev.name == "DISCONNECTED")
            vortexConnected(handle, false);
    }
    void clock_tick() override {
        if (vortexStopped(handle))
            stop();
    }
    bool pause_on_connection_timeout() override { return false; }
    void log(const LogInfo &) override {}
    void acc_event(const AppCustomControlMessageEvent &) override {}
    void external_pki_cert_request(ExternalPKICertRequest &r) override { r.error = true; }
    void external_pki_sign_request(ExternalPKISignRequest &r) override { r.error = true; }
};
} // namespace

extern "C" void vortex_ovpn_run(uintptr_t handle, const char *profile, const char *host, int port,
                                const char *proto, const char *user, const char *password, int client_cert) {
    try {
        Client client(handle);
        Config config;
        config.content = profile;
        config.serverOverride = host;
        config.portOverride = std::to_string(port);
        config.protoOverride = proto;
        config.disableClientCert = !client_cert;
        config.connTimeout = 25;
        config.clockTickMS = 200;
        config.tlsVersionMinOverride = "tls_1_2";
        config.retryOnAuthFailed = false;
        config.enableNonPreferredDCAlgorithms = true; // Allow negotiated AES-CBC on older servers.
        if (client.eval_config(config).error)
            return;
        if (*user) {
            ProvideCreds creds;
            creds.username = user;
            creds.password = password;
            if (client.provide_creds(creds).error)
                return;
        }
        if (!vortexStopped(handle))
            client.connect();
    } catch (...) {
        // No C++ exception or server-supplied error may cross the C interface.
    }
}
