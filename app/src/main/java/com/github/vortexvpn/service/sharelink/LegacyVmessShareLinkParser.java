package com.github.vortexvpn.service.sharelink;

import com.google.gson.Gson;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Objects;

import com.github.vortexvpn.Utils;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.SubscriptionWork;
import com.github.vortexvpn.xrayconfig.GRPCSettings;
import com.github.vortexvpn.xrayconfig.KcpSettings;
import com.github.vortexvpn.xrayconfig.MuxSettings;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.StreamSettings;
import com.github.vortexvpn.xrayconfig.TLSSettings;
import com.github.vortexvpn.xrayconfig.VmessServerSettings;
import com.github.vortexvpn.xrayconfig.VmessSettings;
import com.github.vortexvpn.xrayconfig.VmessShare;
import com.github.vortexvpn.xrayconfig.VmessUser;
import com.github.vortexvpn.xrayconfig.WsSettings;

public class LegacyVmessShareLinkParser implements ShareLinkParser{


    @Override
    public Proxy parse(String uri) throws BadShareLinkException {
        try {
            String cleanUri = ShareLinkRegistry.sanitizeShareUri(uri);
            String payloadPart = cleanUri.replaceFirst("(?i)^vmess://", "").trim();
            String fragmentFallbackLabel = null;
            int hashIdx = payloadPart.indexOf('#');
            if (hashIdx >= 0) {
                String rawFrag = payloadPart.substring(hashIdx + 1).trim();
                payloadPart = payloadPart.substring(0, hashIdx).trim();
                if (!rawFrag.isEmpty()) {
                    try {
                        fragmentFallbackLabel = java.net.URLDecoder.decode(rawFrag.replace("+", "%2B"), "UTF-8");
                    } catch (Exception ignored) {
                        fragmentFallbackLabel = rawFrag;
                    }
                }
            }

            String json = ShadowsocksShareLinkParser.decodeFlexibleBase64ToString(payloadPart).trim();

            Gson gson = new Gson();
            VmessShare vmessShare = gson.fromJson(json, VmessShare.class);
            if (vmessShare == null) {
                throw new BadShareLinkException("empty legacy vmess payload");
            }

            if (vmessShare.v != null && !vmessShare.v.isEmpty() && !"2".equals(vmessShare.v.trim())) {
                throw new BadShareLinkException("unsupported legacy vmess version: " + vmessShare.v);
            }

            if (vmessShare.add == null || vmessShare.port == null || vmessShare.id == null || vmessShare.network == null) {
                throw new BadShareLinkException("add, port, id and net must not be null");
            }

            Proxy proxy = new Proxy();
            if (vmessShare.ps != null && !vmessShare.ps.trim().isEmpty()) {
                proxy.label = vmessShare.ps.trim();
            } else if (fragmentFallbackLabel != null && !fragmentFallbackLabel.isEmpty()) {
                proxy.label = fragmentFallbackLabel;
            } else {
                proxy.label = "VMESS";
            }
            proxy.protocol = "vmess";

            Outbound<VmessSettings> outbound = new Outbound<>();
            outbound.protocol = "vmess";

            // vmess settings
            outbound.settings = new VmessSettings();
            outbound.settings.vnext = new ArrayList<>(1);

            VmessServerSettings vmessServer = new VmessServerSettings();
            vmessServer.address = vmessShare.add.trim();
            vmessServer.port = Integer.parseInt(vmessShare.port.trim());
            vmessServer.users = new ArrayList<>(1);

            VmessUser vmessUser = new VmessUser();
            vmessUser.id = vmessShare.id.trim();
            vmessUser.security = (vmessShare.security != null && !vmessShare.security.trim().isEmpty())
                    ? vmessShare.security.trim() : "auto";
            vmessUser.level = 0;
            vmessServer.users.add(vmessUser);

            outbound.settings.vnext.add(vmessServer);

            // stream settings
            outbound.streamSettings = new StreamSettings();
            String net = vmessShare.network.trim().toLowerCase(java.util.Locale.ROOT);

            if ("tcp".equals(net)) {
                outbound.streamSettings.network = "tcp";
                if ("http".equalsIgnoreCase(vmessShare.type)) {
                    outbound.streamSettings.rawSettings = new com.github.vortexvpn.xrayconfig.RawSettings();
                    outbound.streamSettings.rawSettings.header = new com.github.vortexvpn.xrayconfig.RawHeader();
                    outbound.streamSettings.rawSettings.header.type = "http";
                    outbound.streamSettings.rawSettings.header.request = new com.github.vortexvpn.xrayconfig.RawHttpHeaderRequest();
                    if (vmessShare.host != null && !vmessShare.host.trim().isEmpty()) {
                        outbound.streamSettings.rawSettings.header.request.headers.put("Host", vmessShare.host.trim());
                    }
                    if (vmessShare.path != null && !vmessShare.path.trim().isEmpty()) {
                        java.util.List<String> pathList = new ArrayList<>();
                        for (String p : vmessShare.path.split(",")) {
                            String trimmed = p.trim();
                            if (!trimmed.isEmpty()) {
                                pathList.add(trimmed.startsWith("/") ? trimmed : ("/" + trimmed));
                            }
                        }
                        if (!pathList.isEmpty()) {
                            outbound.streamSettings.rawSettings.header.request.path = pathList;
                        }
                    }
                }
            } else if ("kcp".equals(net) || "mkcp".equals(net)) {
                outbound.streamSettings.network = "kcp";
                outbound.streamSettings.kcpSettings = new KcpSettings();
                outbound.streamSettings.kcpSettings.mtu = 1350;
                outbound.streamSettings.kcpSettings.tti = 50;
                outbound.streamSettings.kcpSettings.uplinkCapacity = 5;
                outbound.streamSettings.kcpSettings.downlinkCapacity = 20;
                outbound.streamSettings.kcpSettings.congestion = true;

                com.github.vortexvpn.xrayconfig.FinalMask fm = new com.github.vortexvpn.xrayconfig.FinalMask();
                String headerType = vmessShare.type != null ? vmessShare.type.trim() : "none";
                if (!headerType.isEmpty() && !"none".equalsIgnoreCase(headerType)) {
                    com.github.vortexvpn.xrayconfig.FinalMaskUDP e = new com.github.vortexvpn.xrayconfig.FinalMaskUDP();
                    e.type = "mkcp-legacy";
                    com.github.vortexvpn.xrayconfig.FinalMaskKCPLegacy legacy = new com.github.vortexvpn.xrayconfig.FinalMaskKCPLegacy();
                    e.settings = legacy;
                    if ("wechat-video".equalsIgnoreCase(headerType)) {
                        legacy.header = "wechat";
                    } else if ("dns".equalsIgnoreCase(headerType)) {
                        legacy.header = "dns";
                        legacy.value = (vmessShare.host != null && !vmessShare.host.isEmpty()) ? vmessShare.host : "example.com";
                    } else {
                        legacy.header = headerType;
                    }
                    fm.udp.add(e);
                }
                com.github.vortexvpn.xrayconfig.FinalMaskUDP seedElem = new com.github.vortexvpn.xrayconfig.FinalMaskUDP();
                seedElem.type = "mkcp-legacy";
                String seedVal = (vmessShare.seed != null && !vmessShare.seed.isEmpty())
                        ? vmessShare.seed : (vmessShare.path != null ? vmessShare.path : "");
                if (!seedVal.isEmpty()) {
                    com.github.vortexvpn.xrayconfig.FinalMaskKCPLegacy seedSettings = new com.github.vortexvpn.xrayconfig.FinalMaskKCPLegacy();
                    seedSettings.header = "";
                    seedSettings.value = seedVal;
                    seedElem.settings = seedSettings;
                }
                fm.udp.add(seedElem);
                outbound.streamSettings.finalmask = gson.toJsonTree(fm).getAsJsonObject();
            } else if ("ws".equals(net)) {
                outbound.streamSettings.network = "ws";
                outbound.streamSettings.wsSettings = new WsSettings();
                outbound.streamSettings.wsSettings.host = (vmessShare.host != null && !vmessShare.host.isEmpty())
                        ? vmessShare.host : vmessShare.add;
                outbound.streamSettings.wsSettings.path = (vmessShare.path != null && !vmessShare.path.isEmpty())
                        ? vmessShare.path : "/";
            } else if ("grpc".equals(net)) {
                outbound.streamSettings.network = "grpc";
                outbound.streamSettings.grpcSettings = new GRPCSettings();
                outbound.streamSettings.grpcSettings.multiMode = "multi".equalsIgnoreCase(vmessShare.type);
                outbound.streamSettings.grpcSettings.serviceName = Objects.requireNonNullElse(vmessShare.path, "");
                outbound.streamSettings.grpcSettings.authority = (vmessShare.host != null && !vmessShare.host.isEmpty())
                        ? vmessShare.host : vmessShare.add;
            } else if ("httpupgrade".equals(net)) {
                outbound.streamSettings.network = "httpupgrade";
                outbound.streamSettings.httpupgradeSettings = new com.github.vortexvpn.xrayconfig.HttpUpgradeSettings();
                outbound.streamSettings.httpupgradeSettings.host = (vmessShare.host != null && !vmessShare.host.isEmpty())
                        ? vmessShare.host : vmessShare.add;
                outbound.streamSettings.httpupgradeSettings.path = (vmessShare.path != null && !vmessShare.path.isEmpty())
                        ? vmessShare.path : "/";
            } else if ("xhttp".equals(net) || "splithttp".equals(net) || "h2".equals(net) || "http".equals(net)) {
                outbound.streamSettings.network = "xhttp";
                outbound.streamSettings.xHttpSettings = new com.github.vortexvpn.xrayconfig.XHttpSettings();
                outbound.streamSettings.xHttpSettings.host = Objects.requireNonNullElse(vmessShare.host, "");
                outbound.streamSettings.xHttpSettings.path = (vmessShare.path != null && !vmessShare.path.isEmpty())
                        ? vmessShare.path : "/";
                String defaultMode = ("h2".equals(net) || "http".equals(net)) ? "stream-one" : "auto";
                String xhttpMode = (vmessShare.mode != null && !vmessShare.mode.trim().isEmpty())
                        ? vmessShare.mode.trim()
                        : ((vmessShare.type != null && !vmessShare.type.trim().isEmpty() && !"none".equalsIgnoreCase(vmessShare.type.trim()))
                                ? vmessShare.type.trim() : defaultMode);
                outbound.streamSettings.xHttpSettings.mode = xhttpMode;
            } else {
                throw new BadShareLinkException("unsupported network type: " + vmessShare.network);
            }

            if ("tls".equalsIgnoreCase(vmessShare.tls)) {
                outbound.streamSettings.security = "tls";
                outbound.streamSettings.tlsSettings = new TLSSettings();
                outbound.streamSettings.tlsSettings.allowInsecure = true;
                String[] parsedAlpn = TLSSettings.parseAlpnCsv(vmessShare.alpn);
                if (parsedAlpn != null && parsedAlpn.length > 0) {
                    outbound.streamSettings.tlsSettings.alpn = parsedAlpn;
                } else if ("grpc".equals(outbound.streamSettings.network)) {
                    outbound.streamSettings.tlsSettings.alpn = new String[]{"h2"};
                } else {
                    outbound.streamSettings.tlsSettings.alpn = new String[]{"h2", "http/1.1"};
                }
                if (vmessShare.sni != null && !vmessShare.sni.isBlank()) {
                    outbound.streamSettings.tlsSettings.serverName = vmessShare.sni.trim();
                } else if (vmessShare.host != null && !vmessShare.host.isBlank()) {
                    outbound.streamSettings.tlsSettings.serverName = vmessShare.host.trim();
                } else {
                    outbound.streamSettings.tlsSettings.serverName = vmessShare.add.trim();
                }
                if (vmessShare.fingerprint != null && !vmessShare.fingerprint.isBlank()) {
                    outbound.streamSettings.tlsSettings.fingerprint = vmessShare.fingerprint.trim();
                } else {
                    outbound.streamSettings.tlsSettings.fingerprint = "chrome";
                }
            } else {
                outbound.streamSettings.security = "none";
            }

            proxy.config = gson.toJson(outbound);

            return proxy;
        } catch (BadShareLinkException e) {
            throw e;
        } catch (Exception e) {
            throw new BadShareLinkException(e);
        }
    }

    @Override
    public String marshal(Proxy proxy) {
        return "";
    }
}
