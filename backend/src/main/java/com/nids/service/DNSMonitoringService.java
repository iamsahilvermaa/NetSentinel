package com.nids.service;

import com.nids.model.DNSRecord;
import com.nids.model.PacketInfo;
import com.nids.util.RawPacketParser;

import java.util.*;

public class DNSMonitoringService {

    private final List<DNSRecord> records = new ArrayList<>();
    private final Map<String, Long> domainCount = new HashMap<>();
    private final Set<String> watchlist = new HashSet<>();

    private final AlertService alertService;

    public DNSMonitoringService(AlertService alertService) {

        this.alertService = alertService;

        watchlist.add("blocked.example");
        watchlist.add("suspicious.example");
    }

    public void analyzeDNS(RawPacketParser.Parsed packet, PacketInfo info) {

        if (!"UDP".equalsIgnoreCase(info.getProtocol())) {
            return;
        }

        if (info.getDestinationPort() != 53) {
            return;
        }

        for (RawPacketParser.DnsQuestionInfo question :
                packet.dnsQuestions()) {

            String domain = normalizeDomain(question.name());

            String queryType = question.type();

            DNSRecord record = new DNSRecord(
                    info.getSourceIP(),
                    info.getDestinationIP(),
                    domain,
                    queryType,
                    info.getTimestamp()
            );

            if (records.size() >= 10000) {
                records.remove(0);
            }

            records.add(record);

            domainCount.put(domain,
                    domainCount.getOrDefault(domain, 0L) + 1);

            System.out.println("DNS Query: " + domain);
            System.out.println("DNS Server: " +
                    info.getDestinationIP());

            if (isWatchedDomain(domain)) {

                alertService.generateAlert(
                        "DNS_WATCHLIST",
                        "MEDIUM",
                        info.getSourceIP(),
                        info.getDestinationIP(),
                        "Watched domain requested: " + domain,
                        info.getTimestamp()
                );
            }
        }
    }

    private String normalizeDomain(String domain) {

        domain = domain.trim().toLowerCase(Locale.ROOT);

        if (domain.endsWith(".")) {
            domain = domain.substring(0, domain.length() - 1);
        }

        return domain;
    }

    private boolean isWatchedDomain(String domain) {

        for (String watched : watchlist) {

            if (domain.equals(watched) ||
                    domain.endsWith("." + watched)) {
                return true;
            }
        }

        return false;
    }

    public void addWatchlistDomain(String domain) {

        if (domain == null || domain.isBlank()) {
            throw new IllegalArgumentException("Domain cannot be empty.");
        }

        String normalized = normalizeDomain(domain);

        if (normalized.length() > 253 ||
                !normalized.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) {

            throw new IllegalArgumentException("Enter a valid domain name.");
        }

        watchlist.add(normalized);
    }

    public void removeWatchlistDomain(String domain) {

        if (domain != null) {
            watchlist.remove(normalizeDomain(domain));
        }
    }

    public Set<String> getWatchlist() {
        return new HashSet<>(watchlist);
    }

    public List<DNSRecord> getRecords() {
        return new ArrayList<>(records);
    }

    public Map<String, Long> getDomainCount() {
        return new HashMap<>(domainCount);
    }

    public long getTotalQueries() {

        long total = 0;

        for (long count : domainCount.values()) {
            total += count;
        }

        return total;
    }

    public int getUniqueDomains() {
        return domainCount.size();
    }

    public void displayDNSStatistics() {

        System.out.println("\n===== DNS MONITORING =====");

        System.out.println("Total DNS Queries: " +
                getTotalQueries());

        System.out.println("Unique Domains: " +
                getUniqueDomains());

        for (Map.Entry<String, Long> entry :
                domainCount.entrySet()) {

            System.out.println(entry.getKey() +
                    " : " + entry.getValue());
        }
    }
}