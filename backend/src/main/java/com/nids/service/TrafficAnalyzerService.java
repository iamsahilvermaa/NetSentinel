package com.nids.service;

import com.nids.model.PacketInfo;
import java.util.HashMap;
import java.util.Map;

public class TrafficAnalyzerService
{



    private long totalPackets = 0;
    private long totalBytes = 0;


    private Map<String, Long> protocolCount = new HashMap<>();
    private Map<String, Long> sourceIpCount = new HashMap<>();
    private Map<String, Long> destinationIpCount = new HashMap<>();

    public void analyzeTraffic(PacketInfo packet) {

        totalPackets++;

        totalBytes += packet.getPacketSize();

        String protocol = packet.getProtocol();
        String sourceIp = packet.getSourceIP();
        String destinationIp = packet.getDestinationIP();

        protocolCount.put(protocol,
                protocolCount.getOrDefault(protocol, 0L) + 1);

        if (!sourceIp.equals("-")) {
            sourceIpCount.put(sourceIp,
                    sourceIpCount.getOrDefault(sourceIp, 0L) + 1);
        }

        if (!destinationIp.equals("-")) {
            destinationIpCount.put(destinationIp,
                    destinationIpCount.getOrDefault(destinationIp, 0L) + 1);
        }
    }

    public void displayStatistics() {

        System.out.println("\n===== NETWORK TRAFFIC SUMMARY =====");

        System.out.println("Total Packets: " + totalPackets);
        System.out.println("Total Bytes: " + totalBytes);

        System.out.println("\nProtocol Distribution:");

        for (Map.Entry<String, Long> entry : protocolCount.entrySet()) {

            double percentage = totalPackets == 0 ? 0 :
                    (entry.getValue() * 100.0) / totalPackets;

            System.out.printf("%s : %d packets (%.2f%%)%n",
                    entry.getKey(),
                    entry.getValue(),
                    percentage);
        }

        System.out.println("\nSource IP Statistics:");

        for (Map.Entry<String, Long> entry : sourceIpCount.entrySet()) {
            System.out.println(entry.getKey() + " : " + entry.getValue());
        }

        System.out.println("\nDestination IP Statistics:");

        for (Map.Entry<String, Long> entry : destinationIpCount.entrySet()) {
            System.out.println(entry.getKey() + " : " + entry.getValue());
        }
    }

    public long getTotalPackets() { return totalPackets; }
    public long getTotalBytes() { return totalBytes; }
    public Map<String, Long> getProtocolCount() { return new HashMap<>(protocolCount); }

    public boolean matchesProtocol(PacketInfo packet, String filter) {

        return filter.equalsIgnoreCase("ALL")
                || packet.getProtocol().equalsIgnoreCase(filter);
    }
}