package com.nids.repository;

import com.nids.database.DatabaseConnection;
import com.nids.model.SecurityAlert;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class AlertRepository {

    public void saveAlert(SecurityAlert alert) throws SQLException {

        String sql = """
                INSERT INTO security_alerts
                (alert_type, severity, source_ip,
                 destination_ip, message, alert_time)
                VALUES (?, ?, ?, ?, ?, ?)
                """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setString(1, alert.getAlertType());
            ps.setString(2, alert.getSeverity());
            ps.setString(3, alert.getSourceIP());
            ps.setString(4, alert.getDestinationIP());
            ps.setString(5, alert.getMessage());
            ps.setTimestamp(6, new Timestamp(alert.getTimestamp()));

            ps.executeUpdate();
        }
    }

    public List<SecurityAlert> getRecentAlerts() throws SQLException {

        List<SecurityAlert> alerts = new ArrayList<>();

        String sql = """
                SELECT * FROM security_alerts
                ORDER BY id DESC
                LIMIT 1000
                """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {

                SecurityAlert alert = new SecurityAlert(
                        rs.getString("alert_type"),
                        rs.getString("severity"),
                        rs.getString("source_ip"),
                        rs.getString("destination_ip"),
                        rs.getString("message"),
                        rs.getTimestamp("alert_time").getTime()
                );

                alerts.add(alert);
            }
        }

        return alerts;
    }

    public long getTotalAlerts() throws SQLException {

        String sql = "SELECT COUNT(*) FROM security_alerts";

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            if (rs.next()) {
                return rs.getLong(1);
            }
        }

        return 0;
    }
}