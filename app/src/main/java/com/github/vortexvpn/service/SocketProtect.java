package com.github.vortexvpn.service;

import java.net.Socket;

public interface SocketProtect {
    void protectFd(int fd);
    void protectSocket(Socket socket);
}
