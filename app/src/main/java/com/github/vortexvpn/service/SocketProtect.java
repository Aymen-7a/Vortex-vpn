package com.github.vortexvpn.service;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;

public interface SocketProtect {
    void protectFd(int fd);
    void protectSocket(Socket socket);

    default void protectDatagramSocket(DatagramSocket socket) {
    }

    default InetAddress[] resolveOnUnderlyingNetwork(String host) throws UnknownHostException {
        return InetAddress.getAllByName(host);
    }
}
