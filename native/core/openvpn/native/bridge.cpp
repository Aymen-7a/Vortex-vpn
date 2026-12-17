// The profile and credentials live only inside the core. Never forward library
// diagnostics (which can include certificates, user names and remote addresses).
#include <sstream>
#include <vector>
#include <openvpn/io/io.hpp>
#include <client/ovpncli.hpp>
#include "../bridge.h"

extern "C" {
int vortexProtect(uintptr_t, int);
int vortexAttach(uintptr_t, const char *, const char *, int);
void vortexConnected(uintptr_t, int);
void vortexFailure(uintptr_t, int);
int vortexStopped(uintptr_t);
}

namespace {
using namespace openvpn::ClientAPI;

class Client final : public OpenVPNClient {
    uintptr_t handle;
    std::string addresses;
    std::string resolvers;
    int mtu = 1500;
    // Only numeric addresses returned for the requested host. These fields
    // are used exclusively by the OpenVPN session's own callback thread.
    std::vector<std::string> endpoints;
    std::string endpoint_port, endpoint_proto;
    std::size_t endpoint_index = 0;
    bool endpoint_chosen = false, received_packet = false;

public:
    Client(uintptr_t handle, const char *resolved, int port, const char *proto)
        : handle(handle), endpoint_port(std::to_string(port)), endpoint_proto(proto) {
        std::istringstream input(resolved);
        for (std::string ip; input >> ip;)
            endpoints.push_back(ip);
    }
    bool remote_override_enabled() override { return endpoints.size() > 1; }
    void remote_override(RemoteOverride &remote) override {
        // The first CONNECTING event is raised on the first received VPN
        // packet. From then on retain the selected IP, including on reconnect:
        // certificate and authentication errors never select a different peer.
        if (endpoint_chosen && !received_packet)
            endpoint_index = (endpoint_index + 1) % endpoints.size();
        endpoint_chosen = true;
        remote.ip = endpoints.at(endpoint_index);
        // Use a numeric transport host even if the core clears its IP cache
        // on reconnect. The original profile controls certificate identity.
        remote.host = remote.ip;
        remote.port = endpoint_port;
        remote.proto = endpoint_proto;
    }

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
        // Forward only precise, terminal event categories, never ev.info.
        if (ev.fatal && ev.error) {
            if (ev.name == "AUTH_FAILED")
                vortexFailure(handle, VORTEX_OVPN_AUTH_REJECTED);
            else if (ev.name == "NEED_CREDS")
                vortexFailure(handle, VORTEX_OVPN_LOCAL_CREDENTIALS);
            else if (ev.name == "CERT_VERIFY_FAIL" || ev.name == "TLS_VERSION_MIN"
                     || ev.name == "SSL_CA_MD_TOO_WEAK" || ev.name == "SSL_CA_KEY_TOO_SMALL")
                vortexFailure(handle, VORTEX_OVPN_TLS_VERIFICATION);
            else if (ev.name == "CONNECTION_TIMEOUT")
                vortexFailure(handle, VORTEX_OVPN_CONNECT_TIMEOUT);
        }
        if (ev.name == "CONNECTED" && !ev.error)
            vortexConnected(handle, true);
        else if (ev.fatal || ev.name == "RECONNECTING" || ev.name == "DISCONNECTED")
            vortexConnected(handle, false);
        if (ev.name == "CONNECTING" || ev.name == "CONNECTED" || ev.fatal)
            received_packet = true;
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
        Client client(handle, host, port, proto);
        Config config;
        config.content = profile;
        if (!client.remote_override_enabled()) {
            config.serverOverride = host;
            config.portOverride = std::to_string(port);
            config.protoOverride = proto;
        }
        config.disableClientCert = !client_cert;
        config.connTimeout = 25;
        config.clockTickMS = 200;
        config.tlsVersionMinOverride = "tls_1_2";
        config.retryOnAuthFailed = false;
        config.enableNonPreferredDCAlgorithms = true; // Allow negotiated AES-CBC on older servers.
        if (client.eval_config(config).error) {
            vortexFailure(handle, VORTEX_OVPN_INVALID_PROFILE);
            return;
        }
        if (*user) {
            ProvideCreds creds;
            creds.username = user;
            creds.password = password;
            if (client.provide_creds(creds).error) {
                vortexFailure(handle, VORTEX_OVPN_LOCAL_CREDENTIALS);
                return;
            }
        }
        if (!vortexStopped(handle) && client.connect().error)
            vortexFailure(handle, VORTEX_OVPN_NATIVE_SESSION);
    } catch (...) {
        // No C++ exception or server-supplied error may cross the C interface.
        vortexFailure(handle, VORTEX_OVPN_NATIVE_SESSION);
    }
}
