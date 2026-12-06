package com.nids.model;

public class NetworkDevice {

    private final String ipAddress;
    private String macAddress;
    private final long firstSeen;
    private long lastSeen;
    private long packetCount;

    public NetworkDevice(String ipAddress,
                         String macAddress,
                         long timestamp) {

        this.ipAddress = ipAddress;
        this.macAddress = macAddress;
        this.firstSeen = timestamp;
        this.lastSeen = timestamp;
        this.packetCount = 1;
    }

    public void updateDevice(String macAddress,
                             long timestamp) {

        if (macAddress != null &&
                !macAddress.equals("-")) {

            this.macAddress = macAddress;
        }

        lastSeen = Math.max(lastSeen, timestamp);
        packetCount++;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getMacAddress() {
        return macAddress;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public long getPacketCount() {
        return packetCount;
    }

    public String getStatus() {

        long inactiveTime =
                System.currentTimeMillis() - lastSeen;

        if (inactiveTime <= 60000) {
            return "RECENTLY SEEN";
        }

        return "INACTIVE";
    }
}