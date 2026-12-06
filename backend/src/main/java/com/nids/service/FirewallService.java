package com.nids.service;

import com.nids.model.FirewallRule;
import com.nids.model.PacketInfo;

import java.util.*;

public class FirewallService {

    private final List<FirewallRule> rules =
            new ArrayList<>();

    private final Map<String, Long> lastAlertTime =
            new HashMap<>();

    private final AlertService alertService;

    private int nextId = 1;

    private long allowedPackets = 0;
    private long blockedPackets = 0;

    private boolean firewallEnabled = true;

    public FirewallService(AlertService alertService) {
        this.alertService = alertService;
    }

    public void addRule(String ipAddress,
                        String action,
                        String description) {

        if (ipAddress == null || ipAddress.isBlank()) {
            throw new IllegalArgumentException(
                    "IP address cannot be empty.");
        }

        if (action == null ||
                (!action.equalsIgnoreCase("ALLOW") &&
                        !action.equalsIgnoreCase("BLOCK"))) {

            throw new IllegalArgumentException(
                    "Action must be ALLOW or BLOCK.");
        }

        ipAddress = normalizeIp(ipAddress);
        action = action.toUpperCase(Locale.ROOT);

        if (description == null) {
            description = "";
        }

        for (FirewallRule rule : rules) {

            if (rule.getIpAddress().equals(ipAddress) &&
                    rule.getAction().equals(action)) {

                System.out.println("Rule already exists.");
                return;
            }
        }

        FirewallRule rule = new FirewallRule(
                nextId++,
                ipAddress,
                action,
                description,
                System.currentTimeMillis()
        );

        rules.add(rule);

        System.out.println("Firewall rule added: " +
                ipAddress + " - " + action);
    }

    /**
     * Accepts only literal IPv4/IPv6 addresses (never performs a DNS lookup) and
     * returns them in the same textual form that packet analysis produces, so an
     * abbreviated IPv6 rule such as "fe80::1" still matches captured packets.
     */
    static String normalizeIp(String input) {

        String ip = input.trim();

        int scope = ip.indexOf('%');

        if (scope >= 0) {
            ip = ip.substring(0, scope);
        }

        boolean ipv4 = ip.matches(
                "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}");

        boolean ipv6 = ip.contains(":") && ip.matches("[0-9a-fA-F:.]+");

        if (!ipv4 && !ipv6) {
            throw new IllegalArgumentException(
                    "Enter a valid IPv4 or IPv6 address.");
        }

        try {
            return java.net.InetAddress.getByName(ip).getHostAddress();
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException(
                    "Enter a valid IPv4 or IPv6 address.");
        }
    }

    public boolean removeRule(int id) {

        Iterator<FirewallRule> iterator =
                rules.iterator();

        while (iterator.hasNext()) {

            FirewallRule rule = iterator.next();

            if (rule.getId() == id) {

                iterator.remove();
                return true;
            }
        }

        return false;
    }

    public boolean setRuleEnabled(int id, boolean enabled) {

        for (FirewallRule rule : rules) {

            if (rule.getId() == id) {

                rule.setEnabled(enabled);
                return true;
            }
        }

        return false;
    }

    public void setFirewallEnabled(boolean enabled) {
        this.firewallEnabled = enabled;
    }

    public boolean isFirewallEnabled() {
        return firewallEnabled;
    }

    public boolean checkPacket(PacketInfo packet) {

        if (!firewallEnabled) {
            allowedPackets++;
            return true;
        }

        String source = packet.getSourceIP();
        String destination = packet.getDestinationIP();

        // BLOCK rules take priority over ALLOW rules.

        for (FirewallRule rule : rules) {

            if (!rule.isEnabled()) {
                continue;
            }

            if (!rule.getAction().equals("BLOCK")) {
                continue;
            }

            if (rule.getIpAddress().equals(source) ||
                    rule.getIpAddress().equals(destination)) {

                blockedPackets++;

                generateBlockAlert(packet, rule);

                return false;
            }
        }

        allowedPackets++;

        return true;
    }

    private void generateBlockAlert(PacketInfo packet,
                                    FirewallRule rule) {

        long time = packet.getTimestamp();

        String key = rule.getId() + "|" +
                packet.getSourceIP() + "|" +
                packet.getDestinationIP();

        Long previousTime = lastAlertTime.get(key);

        if (previousTime != null &&
                time - previousTime < 30000) {

            return;
        }

        lastAlertTime.entrySet().removeIf(
                entry -> time - entry.getValue() >= 30000);

        lastAlertTime.put(key, time);

        alertService.generateAlert(
                "BLOCKLIST_MATCH",
                "HIGH",
                packet.getSourceIP(),
                packet.getDestinationIP(),
                "Simulated block: " + rule.getIpAddress(),
                time
        );
    }

    public List<FirewallRule> getRules() {
        return new ArrayList<>(rules);
    }

    public long getAllowedPackets() {
        return allowedPackets;
    }

    public long getBlockedPackets() {
        return blockedPackets;
    }

    public int getTotalRules() {
        return rules.size();
    }

    public void displayFirewallStatistics() {

        System.out.println("\n===== FIREWALL STATISTICS =====");

        System.out.println("Firewall Enabled: " +
                firewallEnabled);

        System.out.println("Total Rules: " +
                getTotalRules());

        System.out.println("Allowed Packets: " +
                allowedPackets);

        System.out.println("Simulated Blocked Packets: " +
                blockedPackets);

        for (FirewallRule rule : rules) {

            System.out.println(
                    rule.getId() + " | " +
                            rule.getIpAddress() + " | " +
                            rule.getAction() + " | " +
                            (rule.isEnabled() ? "Enabled" : "Disabled")
            );
        }
    }
}