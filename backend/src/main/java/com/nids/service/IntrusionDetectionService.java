package com.nids.service;

import com.nids.model.PacketInfo;

import java.util.*;

public class IntrusionDetectionService
{

    private final AlertService alertService;
    private final Map<String, Map<Integer, Long>> portScanMap =
            new HashMap<>();
    private final Map<String, Deque<Long>> connectionMap =
            new HashMap<>();
    private final Map<String, Deque<Long>> failedConnectionMap =
            new HashMap<>();
    private final Map<String, Deque<Long>> packetRateMap =
            new HashMap<>();
    private final Map<String, Long> lastAlertTime =
            new HashMap<>();
    private final Set<Integer> unusualPorts =  Set.of(4444, 5555, 6667, 31337);

    private static final long TIME_WINDOW = 10000;
    private static final long ALERT_COOLDOWN = 30000;

    private long lastCleanup = 0;

    public IntrusionDetectionService(AlertService alertService)
    {
        this.alertService = alertService;
    }

    public void detectIntrusion(PacketInfo packet)
    {

        String source = packet.getSourceIP();
        String destination = packet.getDestinationIP();
        long time = packet.getTimestamp();

                    if (time - lastCleanup >= TIME_WINDOW)
        {
            cleanup(time);
                        lastCleanup = time;
        }

        if (source == null || destination == null || source.equals("-") || destination.equals("-"))
        {
            return;
        }

        if ("TCP".equalsIgnoreCase(packet.getProtocol()))
        {

            if (hasFlag(packet, "SYN") && !hasFlag(packet, "ACK"))
            {

                detectPortScan(packet);
                detectRepeatedConnections(packet);
                detectUnusualPort(packet);
            }

            if (hasFlag(packet, "RST"))
            {
                detectFailedConnections(packet);
            }

        } else if ("UDP".equalsIgnoreCase(packet.getProtocol()))
        {
            detectUnusualPort(packet);
        }

        detectHighPacketRate(packet);
    }

    private boolean hasFlag(PacketInfo packet, String flag) {

        String flags = packet.getTcpFlags();

        if (flags == null)
        {
            return false;
        }

        return Arrays.asList(flags.split("\\s+")).contains(flag);
    }

    private void detectPortScan(PacketInfo packet)
    {

        String key = packet.getSourceIP() + "|" +
                packet.getDestinationIP();

        long time = packet.getTimestamp();

        Map<Integer, Long> ports = portScanMap.computeIfAbsent(
                key, k -> new HashMap<>());

        ports.entrySet().removeIf(
                entry -> time - entry.getValue() >= TIME_WINDOW);

        ports.put(packet.getDestinationPort(), time);

        if (ports.size() >= 15) {

            raiseAlert(
                    "PORT_SCAN",
                    "HIGH",
                    packet,
                    key,
                    "Multiple destination ports detected: " + ports.size()
            );
        }
    }

    private void detectRepeatedConnections(PacketInfo packet) {

        String key = packet.getSourceIP() + "|" +
                packet.getDestinationIP() + "|" +
                packet.getDestinationPort();

        int count = updateCounter(
                connectionMap, key,
                packet.getTimestamp(), TIME_WINDOW
        );

        if (count >= 20) {

            raiseAlert(
                    "REPEATED_CONNECTION",
                    "MEDIUM",
                    packet,
                    key,
                    "Repeated connection attempts: " + count
            );
        }
    }

    private void detectFailedConnections(PacketInfo packet) {

        String key = packet.getSourceIP() + "|" +
                packet.getDestinationIP();


        int count = updateCounter(
                failedConnectionMap, key,
                packet.getTimestamp(), TIME_WINDOW
        );

        if (count >= 20) {

            raiseAlert(
                    "FAILED_CONNECTION",
                    "LOW",
                    packet,
                    key,
                    "Multiple TCP reset packets detected: " + count
            );
        }
    }

    private void detectUnusualPort(PacketInfo packet)
    {

        int port = packet.getDestinationPort();

        if (unusualPorts.contains(port)) {

            String key = packet.getSourceIP() + "|" +
                    packet.getDestinationIP() + "|" + port;

            raiseAlert(
                    "UNUSUAL_PORT",
                    "LOW",
                    packet,
                    key,
                    "Traffic detected on watched port: " + port
            );
        }
    }

    private void detectHighPacketRate(PacketInfo packet) {

        String source = packet.getSourceIP();

        int count = updateCounter(
                packetRateMap, source,
                packet.getTimestamp(), 1000
        );

        if (count > 500) {

            raiseAlert(
                    "HIGH_PACKET_RATE",
                    "MEDIUM",
                    packet,
                    source,
                    "High packet rate detected: " + count +
                            " packets per second"
            );
        }
    }

    private int updateCounter(Map<String, Deque<Long>> map,
                              String key, long time, long window) {

        Deque<Long> timestamps = map.computeIfAbsent(
                key, k -> new ArrayDeque<>());

        while (!timestamps.isEmpty() &&
                time - timestamps.peekFirst() >= window) {

            timestamps.removeFirst();
        }

        timestamps.addLast(time);

        return timestamps.size();
    }

    private void raiseAlert(String type,
                            String severity,
                            PacketInfo packet, String key,
                            String message) {

        String alertKey = type + "|" + key;

        long time = packet.getTimestamp();

        Long previousTime = lastAlertTime.get(alertKey);

        if (previousTime != null &&
                time - previousTime < ALERT_COOLDOWN)
        {
            return;
        }

        lastAlertTime.put(alertKey, time);

                 alertService.generateAlert(
                type,
                severity,
                packet.getSourceIP(),
                packet.getDestinationIP(),
                         message,
                time
        );
    }

    private void cleanup(long time) {

        cleanCounters(connectionMap, time, TIME_WINDOW);
        cleanCounters(failedConnectionMap, time, TIME_WINDOW);
        cleanCounters(packetRateMap, time, 1000);

        for (Map<Integer, Long> ports : portScanMap.values()) {

            ports.entrySet().removeIf(
                    entry -> time - entry.getValue() >= TIME_WINDOW);
        }

        portScanMap.entrySet().removeIf(
                entry -> entry.getValue().isEmpty());

        lastAlertTime.entrySet().removeIf(
                entry -> time - entry.getValue() >= ALERT_COOLDOWN);
    }

    private void cleanCounters(Map<String, Deque<Long>> map,
                               long time, long window) {

        for (Deque<Long> timestamps : map.values()) {

            while (!timestamps.isEmpty() &&
                    time - timestamps.peekFirst() >= window) {

                timestamps.removeFirst();
            }
        }

        map.entrySet().removeIf(
                entry -> entry.getValue()
                        .isEmpty());
    }
}