package com.nids.ui;

import com.nids.model.AppSettings;
import com.nids.service.SettingsService;

import javax.swing.*;
import java.awt.*;
import java.io.IOException;

public class SettingsPanel extends JPanel {

    private final SettingsService settingsService;

    private final JCheckBox savePackets =
            new JCheckBox("Save captured packets to database");

    private final JCheckBox intrusionDetection =
            new JCheckBox("Enable intrusion detection");

    private final JCheckBox dnsMonitoring =
            new JCheckBox("Enable DNS monitoring");

    private final JCheckBox deviceDiscovery =
            new JCheckBox("Enable device discovery");

    private final JCheckBox firewallEnabled =
            new JCheckBox("Enable simulated firewall");

    private final JCheckBox consoleLogging =
            new JCheckBox("Enable packet console logging");

    private final JSpinner refreshInterval =
            new JSpinner(
                    new SpinnerNumberModel(
                            2000, 500, 10000, 500));

    private final JLabel statusLabel =
            new JLabel("Ready");

    public SettingsPanel(SettingsService settingsService) {

        this.settingsService = settingsService;

        setLayout(new BorderLayout(20, 20));

        setBackground(new Color(245, 247, 250));

        setBorder(BorderFactory.createEmptyBorder(
                25, 25, 25, 25));

        JLabel title = new JLabel("Application Settings");

        title.setFont(
                new Font("Segoe UI", Font.BOLD, 26));

        add(title, BorderLayout.NORTH);

        JPanel settingsContainer = new JPanel();

        settingsContainer.setLayout(
                new BoxLayout(
                        settingsContainer,
                        BoxLayout.Y_AXIS));

        settingsContainer.setBackground(Color.WHITE);

        settingsContainer.setBorder(
                BorderFactory.createEmptyBorder(
                        20, 20, 20, 20));

        JLabel monitoringTitle =
                new JLabel("Monitoring Preferences");

        monitoringTitle.setFont(
                new Font("Segoe UI", Font.BOLD, 18));

        settingsContainer.add(monitoringTitle);

        settingsContainer.add(Box.createVerticalStrut(20));

        JCheckBox[] options = {
                savePackets,
                intrusionDetection,
                dnsMonitoring,
                deviceDiscovery,
                firewallEnabled,
                consoleLogging
        };

        for (JCheckBox option : options) {

            option.setFont(
                    new Font("Segoe UI", Font.PLAIN, 14));

            option.setBackground(Color.WHITE);

            option.setAlignmentX(Component.LEFT_ALIGNMENT);

            settingsContainer.add(option);

            settingsContainer.add(
                    Box.createVerticalStrut(12));
        }

        settingsContainer.add(Box.createVerticalStrut(15));

        JLabel refreshLabel =
                new JLabel("Dashboard refresh interval (ms)");

        settingsContainer.add(refreshLabel);

        settingsContainer.add(
                Box.createVerticalStrut(8));

        refreshInterval.setMaximumSize(
                new Dimension(180, 35));

        refreshInterval.setAlignmentX(
                Component.LEFT_ALIGNMENT);

        settingsContainer.add(refreshInterval);

        settingsContainer.add(Box.createVerticalStrut(25));

        JLabel pathLabel = new JLabel(
                "Settings file: " +
                        settingsService.getSettingsFilePath());

        pathLabel.setForeground(Color.GRAY);

        settingsContainer.add(pathLabel);

        settingsContainer.add(Box.createVerticalGlue());

        add(new JScrollPane(settingsContainer),
                BorderLayout.CENTER);

        JButton saveButton = new JButton("Save Settings");

        JButton resetButton = new JButton("Restore Defaults");

        JPanel footer = new JPanel(new BorderLayout());

        footer.setOpaque(false);

        JPanel buttons = new JPanel(
                new FlowLayout(FlowLayout.LEFT));

        buttons.setOpaque(false);

        buttons.add(saveButton);
        buttons.add(resetButton);

        footer.add(buttons, BorderLayout.NORTH);
        footer.add(statusLabel, BorderLayout.SOUTH);

        add(footer, BorderLayout.SOUTH);

        saveButton.addActionListener(e -> saveSettings());

        resetButton.addActionListener(e -> restoreDefaults());

        loadSettings();
    }

    private void loadSettings() {

        AppSettings settings =
                settingsService.getSettings();

        savePackets.setSelected(
                settings.isSavePackets());

        intrusionDetection.setSelected(
                settings.isIntrusionDetection());

        dnsMonitoring.setSelected(
                settings.isDnsMonitoring());

        deviceDiscovery.setSelected(
                settings.isDeviceDiscovery());

        firewallEnabled.setSelected(
                settings.isFirewallEnabled());

        consoleLogging.setSelected(
                settings.isConsoleLogging());

        refreshInterval.setValue(
                settings.getRefreshInterval());
    }

    private void saveSettings() {

        AppSettings settings = new AppSettings();

        settings.setSavePackets(
                savePackets.isSelected());

        settings.setIntrusionDetection(
                intrusionDetection.isSelected());

        settings.setDnsMonitoring(
                dnsMonitoring.isSelected());

        settings.setDeviceDiscovery(
                deviceDiscovery.isSelected());

        settings.setFirewallEnabled(
                firewallEnabled.isSelected());

        settings.setConsoleLogging(
                consoleLogging.isSelected());

        settings.setRefreshInterval(
                (Integer) refreshInterval.getValue());

        try {

            settingsService.saveSettings(settings);

            statusLabel.setText("Settings saved successfully.");

            JOptionPane.showMessageDialog(
                    this,
                    "Settings saved successfully."
            );

        } catch (IOException e) {

            showError(e);
        }
    }

    private void restoreDefaults() {

        int choice = JOptionPane.showConfirmDialog(
                this,
                "Restore all default settings?",
                "Restore Defaults",
                JOptionPane.YES_NO_OPTION
        );

        if (choice != JOptionPane.YES_OPTION) {
            return;
        }

        try {

            settingsService.restoreDefaults();

            loadSettings();

            statusLabel.setText("Default settings restored.");

        } catch (IOException e) {

            showError(e);
        }
    }

    private void showError(Exception e) {

        JOptionPane.showMessageDialog(
                this,
                e.getMessage(),
                "Settings Error",
                JOptionPane.ERROR_MESSAGE
        );
    }
}