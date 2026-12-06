package com.nids.model;

public class PortScanResult {

    private final String ipAddress;
    private final int port;
    private final String status;
    private final String service;
    private final long responseTime;

    public PortScanResult(String ipAddress, int port,
                          String status, String service,
                          long responseTime) {

        this.ipAddress = ipAddress;
        this.port = port;
        this.status = status;
        this.service = service;
        this.responseTime = responseTime;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public int getPort() {
        return port;
    }

    public String getStatus() {
        return status;
    }

    public String getService() {
        return service;
    }

    public long getResponseTime() {
        return responseTime;
    }
}