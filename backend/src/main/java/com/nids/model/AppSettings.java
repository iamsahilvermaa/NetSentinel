package com.nids.model;

public class AppSettings {

    private boolean savePackets = true;
    private boolean intrusionDetection = true;
    private boolean dnsMonitoring = true;
    private boolean deviceDiscovery = true;
    private boolean firewallEnabled = true;
    private boolean consoleLogging = true;

    private int refreshInterval = 2000;

    public boolean isSavePackets() {
        return savePackets;
    }

    public void setSavePackets(boolean savePackets) {
        this.savePackets = savePackets;
    }

    public boolean isIntrusionDetection() {
        return intrusionDetection;
    }

    public void setIntrusionDetection(boolean intrusionDetection) {
        this.intrusionDetection = intrusionDetection;
    }

    public boolean isDnsMonitoring() {
        return dnsMonitoring;
    }

    public void setDnsMonitoring(boolean dnsMonitoring) {
        this.dnsMonitoring = dnsMonitoring;
    }

    public boolean isDeviceDiscovery() {
        return deviceDiscovery;
    }

    public void setDeviceDiscovery(boolean deviceDiscovery) {
        this.deviceDiscovery = deviceDiscovery;
    }

    public boolean isFirewallEnabled() {
        return firewallEnabled;
    }

    public void setFirewallEnabled(boolean firewallEnabled) {
        this.firewallEnabled = firewallEnabled;
    }

    public boolean isConsoleLogging() {
        return consoleLogging;
    }

    public void setConsoleLogging(boolean consoleLogging) {
        this.consoleLogging = consoleLogging;
    }

    public int getRefreshInterval() {
        return refreshInterval;
    }

    public void setRefreshInterval(int refreshInterval) {

        if (refreshInterval < 500 ||
                refreshInterval > 10000) {

            throw new IllegalArgumentException(
                    "Refresh interval must be between 500 and 10000 ms."
            );
        }

        this.refreshInterval = refreshInterval;
    }
}