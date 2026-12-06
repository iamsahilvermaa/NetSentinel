package com.nids.model;

public class PacketInfo {
        private String sourceIP;
        private String destinationIP;
        private String protocol;
        private int sourcePort;
        private int destinationPort;
        private int packetSize;
        private long timestamp;
        private String tcpFlags;

        public PacketInfo(String sourceIP, String destinationIP, String protocol,
                          int sourcePort, int destinationPort, int packetSize, long timestamp,
                          String tcpFlags) {

            this.sourceIP = sourceIP;
            this.destinationIP = destinationIP;
            this.protocol = protocol;
            this.sourcePort = sourcePort;
            this.destinationPort = destinationPort;
            this.packetSize = packetSize;
            this.timestamp = timestamp;
            this.tcpFlags = tcpFlags;

        }

    public String getSourceIP() {
        return sourceIP;
    }

    public String getDestinationIP() {
        return destinationIP;
    }

    public String getProtocol() {
        return protocol;
    }

    public int getSourcePort() {
        return sourcePort;
    }

    public int getDestinationPort() {
        return destinationPort;
    }

    public int getPacketSize() {
        return packetSize;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getTcpFlags() {
        return tcpFlags;
    }
}
