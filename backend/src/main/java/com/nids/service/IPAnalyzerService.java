package com.nids.service;

import com.nids.model.IPStatistics;
import com.nids.model.PacketInfo;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class IPAnalyzerService {

    private final Map<String, IPStatistics> ipMap =
            new HashMap<>();

    public void analyzeIP(PacketInfo packet) {

        String source = packet.getSourceIP();
        String destination = packet.getDestinationIP();

        int size = packet.getPacketSize();
        String protocol = packet.getProtocol();
        long time = packet.getTimestamp();

        if (source != null && !source.equals("-")) {

            if (!ipMap.containsKey(source)) {
                ipMap.put(source, new IPStatistics(source, time));
            }

            IPStatistics stats = ipMap.get(source);

            stats.addSentPacket(size, protocol, time);
        }

        if (destination != null && !destination.equals("-")) {

            if (!ipMap.containsKey(destination)) {
                ipMap.put(destination,
                        new IPStatistics(destination, time));
            }

            IPStatistics stats = ipMap.get(destination);

            stats.addReceivedPacket(size, protocol, time);
        }
    }

    public IPStatistics searchIP(String ip) {
        return ipMap.get(ip);
    }

    public int getTotalIPs() {
        return ipMap.size();
    }

    public List<IPStatistics> getAllIPs() {
        return new ArrayList<>(ipMap.values());
    }

    public List<IPStatistics> getMostActiveIPs() {

        List<IPStatistics> list = getAllIPs();

        list.sort((a, b) ->
                Long.compare(b.getTotalPackets(),
                        a.getTotalPackets()));

        return list;
    }

    public void displayIPStatistics() {

        System.out.println("\n===== IP ANALYSIS =====");
        System.out.println("Total Unique IPs: " + getTotalIPs());

        List<IPStatistics> list = getMostActiveIPs();

        for (IPStatistics ip : list) {

            System.out.println("\nIP Address: " + ip.getIpAddress());

            System.out.println("Sent Packets: " +
                    ip.getSentPackets());

            System.out.println("Received Packets: " +
                    ip.getReceivedPackets());

            System.out.println("Sent Bytes: " +
                    ip.getSentBytes());

            System.out.println("Received Bytes: " +
                    ip.getReceivedBytes());

            System.out.println("Total Packets: " +
                    ip.getTotalPackets());

            System.out.println("Total Bytes: " +
                    ip.getTotalBytes());

            System.out.println("First Seen: " +
                    Instant.ofEpochMilli(ip.getFirstSeen()));

            System.out.println("Last Seen: " +
                    Instant.ofEpochMilli(ip.getLastSeen()));

            System.out.println("Protocols: " + ip.getProtocols());

            System.out.println("--------------------------");
        }
    }
}