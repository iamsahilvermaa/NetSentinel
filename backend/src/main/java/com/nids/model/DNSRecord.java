package com.nids.model;

public class DNSRecord {

    private final String sourceIP;
    private final String dnsServer;
    private final String domain;
    private final String queryType;
    private final long timestamp;

    public DNSRecord(String sourceIP, String dnsServer,
                     String domain, String queryType,
                     long timestamp) {

        this.sourceIP = sourceIP;
        this.dnsServer = dnsServer;
        this.domain = domain;
        this.queryType = queryType;
        this.timestamp = timestamp;
    }

    public String getSourceIP() {
        return sourceIP;
    }

    public String getDnsServer() {
        return dnsServer;
    }

    public String getDomain() {
        return domain;
    }

    public String getQueryType() {
        return queryType;
    }

    public long getTimestamp() {
        return timestamp;
    }
}