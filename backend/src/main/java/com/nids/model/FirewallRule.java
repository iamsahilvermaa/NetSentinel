package com.nids.model;

public class FirewallRule {

    private final int id;
    private final String ipAddress;
    private final String action;
    private final String description;
    private final long createdAt;

    private boolean enabled;

    public FirewallRule(int id, String ipAddress,
                        String action, String description,
                        long createdAt) {

        this.id = id;
        this.ipAddress = ipAddress;
        this.action = action;
        this.description = description;
        this.createdAt = createdAt;
        this.enabled = true;
    }

    public int getId() {
        return id;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public String getAction() {
        return action;
    }

    public String getDescription() {
        return description;
    }

    public long getCreatedAt() {
        return createdAt;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }
}