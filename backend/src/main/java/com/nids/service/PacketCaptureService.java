package com.nids.service;

import com.nids.database.DatabaseConnection;
import com.nids.model.AppSettings;
import com.nids.model.PacketInfo;
import com.nids.repository.PacketRepository;

import com.nids.util.RawPacketParser;

import org.pcap4j.core.*;

import java.sql.Connection;
import java.util.*;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.sql.SQLException;

public class PacketCaptureService {

    private volatile boolean running = false;

    private Thread captureThread;
    private final Object dataLock = new Object();
    private final Deque<PacketInfo> recent = new ArrayDeque<>();
    private final TreeMap<Long, Long> trafficBuckets = new TreeMap<>();
    private volatile String captureError = "";
    private volatile String storageError = "";
    private final BlockingQueue<PacketInfo> saveQueue = new ArrayBlockingQueue<>(20000);
    private volatile boolean writerActive = false;
    /** Per-adapter counters shown in the UI so a decoding problem can be seen at a glance. */
    private final Map<String, long[]> adapterStats = new ConcurrentHashMap<>();
    private final Map<String, String> adapterLinkTypes = new ConcurrentHashMap<>();
    public List<String> getAdapterDiagnostics() {
        List<String> result = new ArrayList<>();
        for (Map.Entry<String, long[]> e : new TreeMap<>(adapterStats).entrySet()) {
            long[] c = e.getValue();
            result.add(e.getKey() + " - " + adapterLinkTypes.getOrDefault(e.getKey(), "?")
                    + ": " + c[0] + " packets, " + c[1] + " with readable IP/ARP");
        }
        return result;
    }
    public Object getDataLock() { return dataLock; }
    public List<PacketInfo> getRecentPackets() { return new ArrayList<>(recent); }
    public Map<Long, Long> getTrafficBuckets() { return new TreeMap<>(trafficBuckets); }
    public String getCaptureError() { return captureError; }
    public String getStorageError() { return storageError; }
    public synchronized boolean isBusy() { return captureThread != null && captureThread.isAlive(); }


    private final PacketAnalyzerService analyzer;
    private final TrafficAnalyzerService trafficAnalyzer;
    private final AlertService alertService;
    private final IntrusionDetectionService intrusionDetector;
    private final IPAnalyzerService ipAnalyzer;
    private final DNSMonitoringService dnsMonitor;
    private final DeviceDiscoveryService deviceDiscovery;
    private final FirewallService firewallService;
    private final SettingsService settingsService;

    public PacketCaptureService() {

        analyzer = new PacketAnalyzerService();

        trafficAnalyzer = new TrafficAnalyzerService();

        alertService = new AlertService();

        intrusionDetector =
                new IntrusionDetectionService(alertService);

        ipAnalyzer = new IPAnalyzerService();

        dnsMonitor =
                new DNSMonitoringService(alertService);

        deviceDiscovery = new DeviceDiscoveryService();

        firewallService = new FirewallService(alertService);

        settingsService = new SettingsService();
    }

    public synchronized void startCapture(
            PcapNetworkInterface selectedDevice) {

        if (selectedDevice == null) {

            System.out.println("No interface selected.");
            return;
        }

        startCapture(List.of(selectedDevice));
    }

    /**
     * Starts monitoring several network interfaces at once. Every interface is
     * captured on its own thread; all of them feed the same analyzers, so the
     * dashboard shows one combined view.
     */
    public synchronized void startCapture(
            List<PcapNetworkInterface> devices) {

        if (devices == null || devices.isEmpty()) {

            System.out.println("No interface selected.");
            return;
        }

        if (captureThread != null &&
                captureThread.isAlive()) {

            System.out.println("Monitoring is already running.");
            return;
        }

        captureError = "";
        adapterStats.clear();
        adapterLinkTypes.clear();
        running = true;

        List<PcapNetworkInterface> copy = new ArrayList<>(devices);

        captureThread = new Thread(
                () -> capturePackets(copy), "capture-coordinator");

        captureThread.start();
    }

    private void capturePackets(List<PcapNetworkInterface> devices) {

        AtomicLong count = new AtomicLong();
        AtomicInteger opened = new AtomicInteger();
        List<String> errors = new CopyOnWriteArrayList<>();

        Thread writer = new Thread(this::runStorageWriter, "packet-storage");
        writer.setDaemon(true);
        saveQueue.clear();
        writerActive = true;
        writer.start();

        List<Thread> workers = new ArrayList<>();

        try {

            for (PcapNetworkInterface device : devices) {

                String label = device.getDescription() != null
                        ? device.getDescription() : device.getName();

                Thread worker = new Thread(
                        () -> captureDevice(device, label, count, opened, errors),
                        "capture-" + device.getName());

                workers.add(worker);
                worker.start();
            }

            for (Thread worker : workers) {
                worker.join();
            }

        } catch (InterruptedException e) {

            Thread.currentThread().interrupt();

        } finally {

            running = false;

            for (Thread worker : workers) {
                worker.interrupt();
            }

            // A problem is only reported when nothing could be captured at all
            // (or when a single interface was chosen). With "all interfaces",
            // virtual adapters that cannot be opened are simply skipped.
            if (!errors.isEmpty() &&
                    (opened.get() == 0 || devices.size() == 1)) {

                captureError = String.join("; ", errors);
            }

            writerActive = false;

            try {
                writer.join(3000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }

            synchronized (dataLock) {
            trafficAnalyzer.displayStatistics();

            ipAnalyzer.displayIPStatistics();

            dnsMonitor.displayDNSStatistics();

            deviceDiscovery.displayDevices();

            firewallService.displayFirewallStatistics();

            System.out.println("Total Security Alerts: " +
                    alertService.getTotalAlerts());

            }

            System.out.println("Monitoring stopped.");
        }
    }

    private void captureDevice(PcapNetworkInterface device,
                               String label,
                               AtomicLong count,
                               AtomicInteger opened,
                               List<String> errors) {

        try (PcapHandle handle = device.openLive(
                65536,
                PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS,
                1000)) {

            // Frames are decoded by RawPacketParser from the raw bytes, so only
            // the link-layer format matters. Adapters whose format cannot be
            // read (Bluetooth, raw 802.11, WAN miniport...) are skipped.
            int dlt = handle.getDlt().value();

            if (!RawPacketParser.isSupportedLinkType(dlt)) {

                errors.add(label + ": unsupported link type ("
                        + RawPacketParser.linkTypeName(dlt)
                        + "). Choose your normal Wi-Fi/Ethernet adapter, or reinstall"
                        + " Npcap without 'raw 802.11 traffic' support.");
                System.err.println("Skipping " + label + ": link type "
                        + RawPacketParser.linkTypeName(dlt));
                return;
            }

            handle.setBlockingMode(
                    PcapHandle.BlockingMode.NONBLOCKING);

            opened.incrementAndGet();

            long[] counters = new long[2];
            adapterStats.put(label, counters);
            adapterLinkTypes.put(label, RawPacketParser.linkTypeName(dlt));

            System.out.println("Monitoring started on: " + label
                    + " [" + RawPacketParser.linkTypeName(dlt) + "]");

            while (running) {

                byte[] raw = handle.getNextRawPacket();

                if (raw == null) {

                    Thread.sleep(10);
                    continue;
                }

                if (!running) {
                    break;
                }

                long number = count.incrementAndGet();

                AppSettings settings =
                        settingsService.getSettings();

                RawPacketParser.Parsed parsed =
                        RawPacketParser.parse(raw, dlt);

                java.sql.Timestamp stamp = handle.getTimestamp();
                long time = stamp != null
                        ? stamp.getTime() : System.currentTimeMillis();

                PacketInfo info = analyzer.analyzePacket(
                        parsed, raw.length, time);

                counters[0]++;

                if (parsed.decoded()) {
                    counters[1]++;
                }

                // Diagnostic: the first frames of each adapter, in hex, so a
                // decoding problem can be identified from the console.
                if (counters[0] <= 3) {
                    System.out.println("[" + label + "] frame #" + counters[0]
                            + " len=" + raw.length + " -> " + info.getProtocol()
                            + " " + info.getSourceIP() + " > "
                            + info.getDestinationIP() + "  bytes: "
                            + hex(raw, 40));
                }

                boolean allowed = true;
                synchronized (dataLock) {
                recent.addFirst(info);
                if (recent.size() > 1000) recent.removeLast();
                long bucket = info.getTimestamp() / 1000 * 1000;
                trafficBuckets.merge(bucket, 1L, Long::sum);
                while (trafficBuckets.size() > 60) trafficBuckets.pollFirstEntry();
                trafficAnalyzer.analyzeTraffic(info);

                ipAnalyzer.analyzeIP(info);

                if (settings.isIntrusionDetection()) {

                    intrusionDetector.detectIntrusion(info);
                }

                if (settings.isDnsMonitoring()) {

                    dnsMonitor.analyzeDNS(parsed, info);
                }

                if (settings.isDeviceDiscovery()) {

                    deviceDiscovery.discoverDevice(parsed, info);
                }

                if (settings.isFirewallEnabled()) {

                    allowed = firewallService.checkPacket(info);
                }

                }

                if (settings.isSavePackets()) {

                    // Never block capture on the database: hand the packet to the
                    // background writer and drop it if the queue is saturated.
                    if (!saveQueue.offer(info) && storageError.isEmpty()) {
                        storageError = "Packet storage queue is full; some packets were not saved.";
                    }
                }

                if (settings.isConsoleLogging()) {

                    displayPacket(info, number, allowed);
                }
            }

        } catch (PcapNativeException | NotOpenException e) {

            errors.add(label + ": " + e.getMessage());
            System.err.println("Capture error on " + label + ": " + e.getMessage());

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException | LinkageError e) {
            errors.add(label + ": " + e);
            System.err.println("Capture error on " + label + ": " + e);
        }
    }

    private static String hex(byte[] data, int max) {

        StringBuilder sb = new StringBuilder();

        for (int i = 0; i < Math.min(data.length, max); i++) {
            sb.append(String.format("%02x", data[i] & 0xFF));
        }

        return sb.toString();
    }

    private void runStorageWriter() {

        PacketRepository repository = new PacketRepository();
        Connection connection = null;
        List<PacketInfo> batch = new ArrayList<>();
        boolean errorShown = false;

        try {

            while (writerActive || !saveQueue.isEmpty()) {

                batch.clear();

                PacketInfo first;

                try {
                    first = saveQueue.poll(300, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }

                if (first == null) {
                    continue;
                }

                batch.add(first);
                saveQueue.drainTo(batch, 499);

                try {

                    if (connection == null || connection.isClosed()) {
                        connection = DatabaseConnection.getConnection();
                        connection.setAutoCommit(false);
                    }

                    for (PacketInfo packet : batch) {
                        repository.savePacket(connection, packet);
                    }

                    connection.commit();

                    errorShown = false;
                    storageError = "";

                } catch (SQLException e) {

                    storageError = String.valueOf(e.getMessage());

                    if (!errorShown) {
                        System.err.println("Database error: " + e.getMessage());
                        errorShown = true;
                    }

                    closeConnection(connection);
                    connection = null;

                    // Back off while the database is unavailable. The captured
                    // batch is discarded so capture and the API stay responsive.
                    if (!pause(2000)) {
                        break;
                    }
                }
            }

        } finally {
            closeConnection(connection);
        }
    }

    private boolean pause(long millis) {

        long end = System.currentTimeMillis() + millis;

        while (System.currentTimeMillis() < end) {

            if (!writerActive) {
                return false;
            }

            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        return true;
    }

    private void displayPacket(PacketInfo info,
                               long count,
                               boolean allowed) {

        System.out.println("\nPacket Number: " + count);

        System.out.println("Source IP: " +
                info.getSourceIP());

        System.out.println("Destination IP: " +
                info.getDestinationIP());

        System.out.println("Protocol: " +
                info.getProtocol());

        System.out.println("Source Port: " +
                info.getSourcePort());

        System.out.println("Destination Port: " +
                info.getDestinationPort());

        System.out.println("Packet Size: " +
                info.getPacketSize());

        System.out.println("Timestamp: " +
                info.getTimestamp());

        System.out.println("TCP Flags: " +
                info.getTcpFlags());

        System.out.println("IP Policy: " +
                (allowed ? "ALLOW" : "SIMULATED BLOCK"));

        System.out.println("--------------------------");
    }

    private void closeConnection(Connection connection) {

        if (connection != null) {

            try {

                connection.close();

            } catch (SQLException e) {

                System.err.println(e.getMessage());
            }
        }
    }

    public void stopCapture() {

        Thread thread;

        synchronized (this) {

            running = false;
            thread = captureThread;
        }

        if (thread != null &&
                thread != Thread.currentThread()) {

            try {

                thread.join(3000);

                if (thread.isAlive()) {

                    System.out.println(
                            "Monitoring is still stopping.");
                }

            } catch (InterruptedException e) {

                Thread.currentThread().interrupt();
            }
        }
    }

    public boolean isRunning() {

        return running;
    }

    public TrafficAnalyzerService getTrafficAnalyzer() {

        return trafficAnalyzer;
    }

    public AlertService getAlertService() {

        return alertService;
    }

    public IPAnalyzerService getIpAnalyzer() {

        return ipAnalyzer;
    }

    public DNSMonitoringService getDnsMonitor() {

        return dnsMonitor;
    }

    public DeviceDiscoveryService getDeviceDiscovery() {

        return deviceDiscovery;
    }

    public FirewallService getFirewallService() {

        return firewallService;
    }

    public SettingsService getSettingsService() {

        return settingsService;
    }
}