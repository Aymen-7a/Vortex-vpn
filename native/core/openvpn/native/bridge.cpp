#include "bridge.h"

#include <openvpn/io/io.hpp>
#include <client/ovpncli.hpp>

namespace {
using namespace openvpn::ClientAPI;

// Preserve the first fatal cause across disconnect/teardown notifications.
// Never send profile data, event.info or OpenVPN log strings across the ABI.
class Client final : public OpenVPNClient {
    uintptr_t handle;
    bool terminal = false;
    std::string addresses;
    std::string resolvers;
    int mtu = 1500;

    static void append(std::string &list, const std::string &address) {
        if (!list.empty())
            list.push_back(',');
        list.append(address);
    }

public:
    explicit Client(uintptr_t handle) : handle(handle) {}

    void fail(VortexOpenVPNEvent reason) {
        if (!terminal) {
            terminal = true;
            vortexEvent(handle, reason);
        }
    }

    bool socket_protect(openvpn_io::detail::socket_type fd, std::string, bool) override {
        if (terminal || vortexStopped(handle))
            return false;
        if (vortexProtect(handle, fd))
            return true;
        fail(VORTEX_PROTECT_FAILED);
        return false;
    }

    bool tun_builder_new() override {
        addresses.clear();
        resolvers.clear();
        mtu = 1500;
        return !terminal && !vortexStopped(handle);
    }

    bool tun_builder_add_address(const std::string &ip, int, const std::string &, bool, bool) override {
        append(addresses, ip);
        return true;
    }

    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override {
        resolvers.clear();
        for (const auto &entry : dns.servers) {
            for (const auto &server : entry.second.addresses) {
                if (!server.port || server.port == 53)
                    append(resolvers, server.address);
            }
        }
        return true;
    }

    bool tun_builder_set_mtu(int value) override {
        mtu = value;
        return true;
    }

    // Xray selects the outbound. Only its userspace IP stack receives this
    // virtual interface. Never change OS routes or honor direct exclusions.
    bool tun_builder_set_remote_address(const std::string &, bool) override { return true; }
    bool tun_builder_reroute_gw(bool, bool, unsigned int) override { return true; }
    bool tun_builder_add_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string &, int, int, bool) override { return true; }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_persist() override { return false; }

    int tun_builder_establish() override {
        if (terminal || vortexStopped(handle))
            return -1;
        const int fd = addresses.empty() ? -1 : vortexAttach(handle, addresses.data(), resolvers.data(), mtu);
        if (fd < 0)
            fail(VORTEX_TUN_FAILED);
        return fd;
    }

    void event(const Event &ev) override {
        if (terminal)
            return;
        const auto &name = ev.name;
        if (name == "CONNECTED" && !ev.error)
            vortexEvent(handle, VORTEX_CONNECTED);
        else if (name == "RECONNECTING")
            vortexEvent(handle, VORTEX_RECONNECTING);
        else if (name == "DISCONNECTED")
            vortexEvent(handle, VORTEX_DISCONNECTED);
        else if (name == "AUTH_FAILED")
            fail(VORTEX_AUTH_FAILED);
        else if (name == "NEED_CREDS" || name == "DYNAMIC_CHALLENGE" || name == "SESSION_EXPIRED")
            fail(VORTEX_CREDENTIALS_REQUIRED);
        else if (name == "CERT_VERIFY_FAIL" || name.rfind("TLS_", 0) == 0 || name.rfind("SSL_", 0) == 0)
            fail(VORTEX_TLS_FAILED);
        else if (name == "CONNECTION_TIMEOUT" || name == "INACTIVE_TIMEOUT")
            fail(VORTEX_TIMEOUT);
        else if (name == "CLIENT_SETUP" || name == "COMPRESS_ERROR")
            fail(VORTEX_CONFIG_ERROR);
        else if (name.rfind("TUN_", 0) == 0)
            fail(VORTEX_TUN_FAILED);
        else if (ev.fatal)
            fail(VORTEX_TRANSPORT_ERROR);
    }

    void clock_tick() override {
        if (terminal || vortexStopped(handle))
            stop();
    }

    bool pause_on_connection_timeout() override { return false; }
    void acc_event(const AppCustomControlMessageEvent &) override {}
    void log(const LogInfo &) override {}
    void external_pki_cert_request(ExternalPKICertRequest &r) override { r.error = true; }
    void external_pki_sign_request(ExternalPKISignRequest &r) override { r.error = true; }
};
} // namespace

extern "C" void vortex_ovpn_run(uintptr_t handle, const char *profile, const char *host, int port,
                                const char *proto, const char *user, const char *pass, int client_cert) {
    using namespace openvpn::ClientAPI;
    try {
        Client client(handle);
        Config config;
        config.content = profile;
        config.serverOverride = host;
        config.portOverride = std::to_string(port);
        config.protoOverride = proto;
        config.disableClientCert = !client_cert;
        config.connTimeout = 25;
        config.clockTickMS = 100;
        config.retryOnAuthFailed = false;
        config.tlsVersionMinOverride = "tls_1_2";
        const auto parsed = client.eval_config(config);
        if (parsed.error) {
            client.fail(VORTEX_CONFIG_ERROR);
            return;
        }
        if (parsed.privateKeyPasswordRequired || (!parsed.autologin && !*user)) {
            client.fail(VORTEX_CREDENTIALS_REQUIRED);
            return;
        }
        if (*user) {
            ProvideCreds creds;
            creds.username = user;
            creds.password = pass;
            if (client.provide_creds(creds).error) {
                client.fail(VORTEX_CREDENTIALS_REQUIRED);
                return;
            }
        }
        if (vortexStopped(handle))
            return;
        const auto result = client.connect();
        if (result.error)
            client.fail(VORTEX_CONFIG_ERROR);
    } catch (...) {
        // Do not unwind a C++ exception through Go or expose library text.
        vortexEvent(handle, VORTEX_TRANSPORT_ERROR);
    }
}
