package com.nids.service;

import com.nids.model.NetworkDevice;
import com.nids.model.PacketInfo;

import com.nids.util.RawPacketParser;

import java.net.InetAddress;
import java.time.Instant;
import java.util.*;

public class DeviceDiscoveryService {

    private final Map<String, NetworkDevice> devices =
            new HashMap<>();

    public void discoverDevice(RawPacketParser.Parsed packet,
                               PacketInfo info) {

        long time = info.getTimestamp();

        if (packet.arp) {

            String ip = packet.arpSenderIp;

            String mac = packet.arpSenderMac;

            if (isLocalAddress(ip)) {
                updateDevice(ip, mac, time);
            }

            return;
        }

        String sourceIP = info.getSourceIP();

        if (!isLocalAddress(sourceIP)) {
            return;
        }

        String macAddress = packet.srcMac;

        updateDevice(sourceIP, macAddress, time);
    }

    private boolean isLocalAddress(String ip) {

        if (ip == null || ip.equals("-") || ip.isBlank()) {
            return false;
        }

        try {

            InetAddress address = InetAddress.getByName(ip);

            if (address.isMulticastAddress() ||
                    address.isAnyLocalAddress() ||
                    address.isLoopbackAddress()) {

                return false;
            }

            return address.isSiteLocalAddress() ||
                    address.isLinkLocalAddress() ||
                    ip.toLowerCase(Locale.ROOT).startsWith("fc") ||
                    ip.toLowerCase(Locale.ROOT).startsWith("fd");

        } catch (Exception e) {

            return false;
        }
    }

    private void updateDevice(String ip, String mac,
                              long timestamp) {

        NetworkDevice device = devices.get(ip);

        if (device == null) {

            device = new NetworkDevice(
                    ip, mac, timestamp);

            devices.put(ip, device);

            System.out.println("Device discovered: " + ip);

        } else {

            device.updateDevice(mac, timestamp);
        }
    }

    public NetworkDevice searchDevice(String ip) {
        return devices.get(ip);
    }

    public List<NetworkDevice> getDevices() {
        return new ArrayList<>(devices.values());
    }

    public int getTotalDevices() {
        return devices.size();
    }

    public int getActiveDevices() {

        int count = 0;

        for (NetworkDevice device : devices.values()) {

            if (device.getStatus().equals("RECENTLY SEEN")) {
                count++;
            }
        }

        return count;
    }

    public void displayDevices() {

        System.out.println("\n===== NETWORK DEVICES =====");

        System.out.println("Discovered IPs: " +
                getTotalDevices());

        System.out.println("Recently Seen: " +
                getActiveDevices());

        for (NetworkDevice device : devices.values()) {

            System.out.println("\nIP Address: " +
                    device.getIpAddress());

            System.out.println("MAC Address: " +
                    device.getMacAddress());

            System.out.println("Status: " +
                    device.getStatus());

            System.out.println("Packets: " +
                    device.getPacketCount());

            System.out.println("First Seen: " +
                    Instant.ofEpochMilli(device.getFirstSeen()));

            System.out.println("Last Seen: " +
                    Instant.ofEpochMilli(device.getLastSeen()));

            System.out.println("--------------------------");
        }
    }
}