package com.github.vortexvpn;

public class NotificationID {
    private static int id = 1;

    public synchronized static int getID() {
        int i = id;
        id++;
        return i;
    }
}
