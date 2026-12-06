package com.nids.service;

import com.nids.model.PortScanResult;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class PortScannerService {

    private final Map<Integer, String> services = new HashMap<>();

    public PortScannerService() {

        services.put(21, "FTP");
        services.put(22, "SSH");
        services.put(23, "Telnet");
        services.put(25, "SMTP");
        services.put(53, "DNS");
        services.put(80, "HTTP");
        services.put(110, "POP3");
        services.put(143, "IMAP");
        services.put(443, "HTTPS");
        services.put(445, "SMB");
        services.put(3306, "MySQL");
        services.put(3389, "RDP");
        services.put(5432, "PostgreSQL");
        services.put(8080, "HTTP Alternative");
    }

    public PortScanResult scanPort(int port) {

        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid port number.");
        }

        String ip = "127.0.0.1";
        String status;
        long start = System.nanoTime();

        try (Socket socket = new Socket()) {

            socket.connect(new InetSocketAddress(ip, port), 500);

            status = "OPEN";

        } catch (SocketTimeoutException e) {

            status = "TIMEOUT";

        } catch (ConnectException e) {

            status = "CLOSED";

        } catch (IOException e) {

            status = "ERROR";
        }

        long responseTime =
                (System.nanoTime() - start) / 1_000_000;

        String service = services.getOrDefault(port, "Unknown");

        return new PortScanResult(
                ip, port, status, service, responseTime
        );
    }

    public List<PortScanResult> scanCommonPorts() {

        List<PortScanResult> results = new ArrayList<>();

        int[] commonPorts = {
                21, 22, 23, 25, 53, 80,
                110, 143, 443, 445,
                3306, 3389, 5432, 8080
        };

        for (int port : commonPorts) {
            results.add(scanPort(port));
        }

        return results;
    }

    public List<PortScanResult> getOpenPorts(
            List<PortScanResult> results) {

        List<PortScanResult> openPorts = new ArrayList<>();

        for (PortScanResult result : results) {

            if (result.getStatus().equals("OPEN")) {
                openPorts.add(result);
            }
        }

        return openPorts;
    }

    public void displayResults(List<PortScanResult> results) {

        System.out.println("\n===== PORT SCAN RESULTS =====");

        System.out.printf(
                "%-8s %-12s %-22s %-15s%n",
                "Port", "Status", "Service", "Response Time"
        );

        for (PortScanResult result : results) {

            System.out.printf(
                    "%-8d %-12s %-22s %-15s%n",
                    result.getPort(),
                    result.getStatus(),
                    result.getService(),
                    result.getResponseTime() + " ms"
            );
        }

        System.out.println("\nTotal Scanned Ports: " + results.size());

        System.out.println("Open Ports: " +
                getOpenPorts(results).size());
    }
}