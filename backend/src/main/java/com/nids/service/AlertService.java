package com.nids.service;

import com.nids.model.SecurityAlert;
import com.nids.repository.AlertRepository;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public class AlertService
{

    private int totalAlerts;
    private volatile String storageError = "";
    private final List<SecurityAlert> alerts = new ArrayList<>();

    // Alerts are raised while the shared data lock is held. Writing them to the
    // database on that thread froze the whole API whenever PostgreSQL was slow or
    // down, so persistence happens on a single background thread instead.
    private final ThreadPoolExecutor storage = new ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(1000),
            runnable -> {
                Thread t = new Thread(runnable, "alert-storage");
                t.setDaemon(true);
                return t;
            },
            (runnable, executor) -> storageError =
                    "Alert storage queue is full; some alerts were not saved.");

    private final AlertRepository repository = new AlertRepository();

    public String getStorageError() { return storageError; }

    public void generateAlert(String type,
                              String severity,
                              String sourceIP, String destinationIP,
                              String message, long timestamp) {

        SecurityAlert alert = new SecurityAlert(
                type, severity, sourceIP,
                destinationIP, message, timestamp
        );

        alerts.add(alert);
        if (alerts.size() > 1000) alerts.remove(0);
        totalAlerts++;

        storage.execute(() -> {
            try {
                repository.saveAlert(alert);
                storageError = "";
            } catch (SQLException e) {
                storageError = String.valueOf(e.getMessage());
                System.err.println("Alert storage failed: " + e.getMessage());
            }
        });

        System.out.println("\n===== SECURITY ALERT =====");
        System.out.println("Type: " + alert.getAlertType());
        System.out.println("Severity: " + alert.getSeverity());
        System.out.println("Source IP: " + alert.getSourceIP());
        System.out.println("Destination IP: " + alert.getDestinationIP());
        System.out.println("Message: " + alert.getMessage());
        System.out.println("Time: " + Instant.ofEpochMilli(timestamp));
        System.out.println("==========================\n");
    }

    public List<SecurityAlert> getAlerts()
    {
        return new ArrayList<>(alerts);
    }

    public int getTotalAlerts() {
        return totalAlerts;
    }

    public void clearAlerts() {
        alerts.clear();
        totalAlerts = 0;
    }
}
