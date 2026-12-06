package com.nids.service;

import com.nids.model.AppSettings;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

import java.nio.file.Files;
import java.nio.file.Path;

import java.util.Properties;

public class SettingsService {

    private static final Path SETTINGS_FILE =
            Path.of(
                    System.getProperty("user.home"),
                    ".nids",
                    "settings.properties"
            );

    private volatile AppSettings settings;

    public SettingsService() {

        settings = loadSettings();
    }

    private AppSettings loadSettings() {

        AppSettings loaded = new AppSettings();

        if (!Files.exists(SETTINGS_FILE)) {
            return loaded;
        }

        Properties properties = new Properties();

        try (InputStream input =
                     Files.newInputStream(SETTINGS_FILE)) {

            properties.load(input);

            loaded.setSavePackets(Boolean.parseBoolean(
                    properties.getProperty("savePackets", "true")));

            loaded.setIntrusionDetection(Boolean.parseBoolean(
                    properties.getProperty("intrusionDetection", "true")));

            loaded.setDnsMonitoring(Boolean.parseBoolean(
                    properties.getProperty("dnsMonitoring", "true")));

            loaded.setDeviceDiscovery(Boolean.parseBoolean(
                    properties.getProperty("deviceDiscovery", "true")));

            loaded.setFirewallEnabled(Boolean.parseBoolean(
                    properties.getProperty("firewallEnabled", "true")));

            loaded.setConsoleLogging(Boolean.parseBoolean(
                    properties.getProperty("consoleLogging", "true")));

            loaded.setRefreshInterval(Integer.parseInt(
                    properties.getProperty("refreshInterval", "2000")));

        } catch (IOException | IllegalArgumentException e) {

            System.err.println(
                    "Unable to load settings: " + e.getMessage());

            return new AppSettings();
        }

        return loaded;
    }

    public synchronized void saveSettings(AppSettings updated)
            throws IOException {

        AppSettings copy = copySettings(updated);

        Properties properties = new Properties();

        properties.setProperty(
                "savePackets",
                String.valueOf(copy.isSavePackets()));

        properties.setProperty(
                "intrusionDetection",
                String.valueOf(copy.isIntrusionDetection()));

        properties.setProperty(
                "dnsMonitoring",
                String.valueOf(copy.isDnsMonitoring()));

        properties.setProperty(
                "deviceDiscovery",
                String.valueOf(copy.isDeviceDiscovery()));

        properties.setProperty(
                "firewallEnabled",
                String.valueOf(copy.isFirewallEnabled()));

        properties.setProperty(
                "consoleLogging",
                String.valueOf(copy.isConsoleLogging()));

        properties.setProperty(
                "refreshInterval",
                String.valueOf(copy.getRefreshInterval()));

        Files.createDirectories(SETTINGS_FILE.getParent());

        try (OutputStream output =
                     Files.newOutputStream(SETTINGS_FILE)) {

            properties.store(output, "NIDS Application Settings");
        }

        settings = copy;
    }

    public AppSettings getSettings() {

        return copySettings(settings);
    }

    public void restoreDefaults() throws IOException {

        saveSettings(new AppSettings());
    }

    private AppSettings copySettings(AppSettings original) {

        AppSettings copy = new AppSettings();

        copy.setSavePackets(original.isSavePackets());

        copy.setIntrusionDetection(
                original.isIntrusionDetection());

        copy.setDnsMonitoring(
                original.isDnsMonitoring());

        copy.setDeviceDiscovery(
                original.isDeviceDiscovery());

        copy.setFirewallEnabled(
                original.isFirewallEnabled());

        copy.setConsoleLogging(
                original.isConsoleLogging());

        copy.setRefreshInterval(
                original.getRefreshInterval());

        return copy;
    }

    public String getSettingsFilePath() {

        return SETTINGS_FILE.toAbsolutePath().toString();
    }
}