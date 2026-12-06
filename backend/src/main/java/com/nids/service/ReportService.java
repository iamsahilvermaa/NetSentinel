package com.nids.service;

import com.nids.database.DatabaseConnection;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.util.LinkedHashMap;
import java.util.Map;

public class ReportService {

    public long getTotalPackets() throws SQLException {

        return getCount("SELECT COUNT(*) FROM packets");
    }

    public long getTotalAlerts() throws SQLException {

        return getCount("SELECT COUNT(*) FROM security_alerts");
    }

    public long getTotalBytes() throws SQLException {

        return getCount(
                "SELECT COALESCE(SUM(packet_size), 0) FROM packets"
        );
    }

    private long getCount(String sql) throws SQLException {

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            if (rs.next()) {
                return rs.getLong(1);
            }
        }

        return 0;
    }

    public Map<String, Long> getProtocolDistribution()
            throws SQLException {

        String sql = """
                SELECT protocol, COUNT(*) AS total
                FROM packets
                GROUP BY protocol
                ORDER BY total DESC
                """;

        return getDistribution(sql);
    }

    public Map<String, Long> getSeverityDistribution()
            throws SQLException {

        String sql = """
                SELECT severity, COUNT(*) AS total
                FROM security_alerts
                GROUP BY severity
                ORDER BY total DESC
                """;

        return getDistribution(sql);
    }

    public Map<String, Long> getAlertTypeDistribution()
            throws SQLException {

        String sql = """
                SELECT alert_type, COUNT(*) AS total
                FROM security_alerts
                GROUP BY alert_type
                ORDER BY total DESC
                """;

        return getDistribution(sql);
    }

    private Map<String, Long> getDistribution(String sql)
            throws SQLException {

        Map<String, Long> result = new LinkedHashMap<>();

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {

                result.put(
                        rs.getString(1),
                        rs.getLong(2)
                );
            }
        }

        return result;
    }

    public String generateSummary() throws SQLException {

        StringBuilder report = new StringBuilder();

        report.append("===== NETWORK SECURITY REPORT =====\n\n");

        report.append("Total Packets: ")
                .append(getTotalPackets()).append("\n");

        report.append("Total Security Alerts: ")
                .append(getTotalAlerts()).append("\n");

        report.append("Total Captured Bytes: ")
                .append(getTotalBytes()).append("\n");

        report.append("\nPROTOCOL DISTRIBUTION\n");

        for (Map.Entry<String, Long> entry :
                getProtocolDistribution().entrySet()) {

            report.append(entry.getKey())
                    .append(": ")
                    .append(entry.getValue())
                    .append("\n");
        }

        report.append("\nALERT SEVERITY DISTRIBUTION\n");

        for (Map.Entry<String, Long> entry :
                getSeverityDistribution().entrySet()) {

            report.append(entry.getKey())
                    .append(": ")
                    .append(entry.getValue())
                    .append("\n");
        }

        report.append("\nALERT TYPE DISTRIBUTION\n");

        for (Map.Entry<String, Long> entry :
                getAlertTypeDistribution().entrySet()) {

            report.append(entry.getKey())
                    .append(": ")
                    .append(entry.getValue())
                    .append("\n");
        }

        return report.toString();
    }

    public void exportPackets(Path file)
            throws SQLException, IOException {

        String sql = """
                SELECT id, source_ip, destination_ip,
                       protocol, source_port, destination_port,
                       packet_size, packet_time, tcp_flags
                FROM packets
                ORDER BY id DESC
                """;

        exportCSV(sql, file);
    }

    public void exportAlerts(Path file)
            throws SQLException, IOException {

        String sql = """
                SELECT id, alert_type, severity,
                       source_ip, destination_ip,
                       message, alert_time
                FROM security_alerts
                ORDER BY id DESC
                """;

        exportCSV(sql, file);
    }

    public void exportSummary(Path file)
            throws SQLException, IOException {

        Files.writeString(
                file,
                generateSummary(),
                StandardCharsets.UTF_8
        );
    }

    private void exportCSV(String sql, Path file)
            throws SQLException, IOException {

        try (Connection connection = DatabaseConnection.getConnection()) {

            connection.setAutoCommit(false);

            try (PreparedStatement ps = connection.prepareStatement(sql)) {

                ps.setFetchSize(1000);

                try (ResultSet rs = ps.executeQuery();
                     BufferedWriter writer = Files.newBufferedWriter(
                             file, StandardCharsets.UTF_8)) {

                    ResultSetMetaData metadata = rs.getMetaData();

                    int columns = metadata.getColumnCount();

                    for (int i = 1; i <= columns; i++) {

                        writer.write(
                                escapeCSV(metadata.getColumnLabel(i)));

                        if (i < columns) {
                            writer.write(",");
                        }
                    }

                    writer.newLine();

                    while (rs.next()) {

                        for (int i = 1; i <= columns; i++) {

                            writer.write(
                                    escapeCSV(rs.getString(i)));

                            if (i < columns) {
                                writer.write(",");
                            }
                        }

                        writer.newLine();
                    }
                }
            }

            connection.commit();
        }
    }

    private String escapeCSV(String value) {

        if (value == null) {
            return "";
        }

        String trimmed = value.stripLeading();

        if (!trimmed.isEmpty() &&
                "=+-@".indexOf(trimmed.charAt(0)) >= 0) {

            value = "'" + value;
        }

        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}