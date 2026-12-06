package com.nids.model;

import java.util.HashMap;
import java.util.Map;

public class IPStatistics {

    private String ipAddress;
    private long sentPackets;
    private long receivedPackets;
    private long sentBytes;
    private long receivedBytes;
    private long firstSeen;
    private long lastSeen;

    private Map<String, Long> protocols = new HashMap<>();

    public IPStatistics(String ipAddress, long timestamp) {
        this.ipAddress = ipAddress;
        this.firstSeen = timestamp;
        this.lastSeen = timestamp;
    }

    public void addSentPacket(int size, String protocol, long timestamp) {

        sentPackets++;
        sentBytes += size;

        updateProtocol(protocol);
        updateTime(timestamp);
    }

    public void addReceivedPacket(int size, String protocol, long timestamp) {

        receivedPackets++;
        receivedBytes += size;

        updateProtocol(protocol);
        updateTime(timestamp);
    }

    private void updateProtocol(String protocol) {

        protocols.put(protocol,
                protocols.getOrDefault(protocol, 0L) + 1);
    }

    private void updateTime(long timestamp) {

        firstSeen = Math.min(firstSeen, timestamp);
        lastSeen = Math.max(lastSeen, timestamp);
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public long getSentPackets() {
        return sentPackets;
    }

    public long getReceivedPackets() {
        return receivedPackets;
    }

    public long getSentBytes() {
        return sentBytes;
    }

    public long getReceivedBytes() {
        return receivedBytes;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public long getTotalPackets() {
        return sentPackets + receivedPackets;
    }

    public long getTotalBytes() {
        return sentBytes + receivedBytes;
    }

    public Map<String, Long> getProtocols() {
        return new HashMap<>(protocols);
    }
}