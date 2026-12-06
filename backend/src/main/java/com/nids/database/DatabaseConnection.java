package com.nids.database;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class DatabaseConnection {

    private static final String URL = env("NIDS_DB_URL",
            "jdbc:postgresql://localhost:5432/nids_db?connectTimeout=3&socketTimeout=5");

    private static final String USER = env("NIDS_DB_USER", "postgres");

    private static final String PASSWORD = System.getenv("NIDS_DB_PASSWORD");

    private static String env(String name, String fallback) {

        String value = System.getenv(name);

        return value == null || value.isBlank() ? fallback : value;
    }

    public static Connection getConnection() throws SQLException {

        if (PASSWORD == null) {
            throw new SQLException(
                    "Database password is not configured. "
                            + "Set the NIDS_DB_PASSWORD environment variable and restart the Java API.");
        }

        try {
            // Register the driver explicitly. With "mvn exec:java" the driver is not
            // visible to DriverManager's own class loader, which caused
            // "No suitable driver found for jdbc:postgresql://...".
            Class.forName("org.postgresql.Driver");
        } catch (ClassNotFoundException e) {
            throw new SQLException(
                    "PostgreSQL JDBC driver is missing from the classpath. "
                            + "Reload Maven dependencies (or run 'mvn clean compile') and restart.");
        }

        return DriverManager.getConnection(URL, USER, PASSWORD);
    }
}
