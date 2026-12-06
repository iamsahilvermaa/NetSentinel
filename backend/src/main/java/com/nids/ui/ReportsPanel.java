package com.nids.ui;

import com.nids.service.ReportService;

import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.nio.file.Path;

public class ReportsPanel extends JPanel {

    private final ReportService reportService =
            new ReportService();

    private final JTextArea reportArea = new JTextArea();

    private final JButton refreshButton =
            new JButton("Refresh Report");

    private final JButton packetsButton =
            new JButton("Export Packets");

    private final JButton alertsButton =
            new JButton("Export Alerts");

    private final JButton summaryButton =
            new JButton("Export Summary");

    private final JLabel statusLabel =
            new JLabel("Ready");

    public ReportsPanel() {

        setLayout(new BorderLayout(15, 15));
        setBackground(new Color(245, 247, 250));

        setBorder(BorderFactory.createEmptyBorder(
                25, 25, 25, 25));

        JLabel title = new JLabel("Reports & Analytics");

        title.setFont(new Font(
                "Segoe UI", Font.BOLD, 26));

        JPanel header = new JPanel(new BorderLayout());

        header.setOpaque(false);
        header.add(title, BorderLayout.NORTH);

        JLabel subtitle = new JLabel(
                "Analyze and export stored network records");

        subtitle.setForeground(Color.GRAY);

        header.add(subtitle, BorderLayout.SOUTH);

        add(header, BorderLayout.NORTH);

        reportArea.setEditable(false);

        reportArea.setFont(
                new Font("Monospaced", Font.PLAIN, 14));

        reportArea.setMargin(new Insets(15, 15, 15, 15));

        add(new JScrollPane(reportArea), BorderLayout.CENTER);

        JPanel footer = new JPanel(new BorderLayout());

        footer.setOpaque(false);

        JPanel buttons = new JPanel(new FlowLayout(
                FlowLayout.LEFT));

        buttons.setOpaque(false);

        buttons.add(refreshButton);
        buttons.add(packetsButton);
        buttons.add(alertsButton);
        buttons.add(summaryButton);

        footer.add(buttons, BorderLayout.NORTH);
        footer.add(statusLabel, BorderLayout.SOUTH);

        add(footer, BorderLayout.SOUTH);

        refreshButton.addActionListener(e -> refreshReport());

        packetsButton.addActionListener(e -> exportReport("packets"));

        alertsButton.addActionListener(e -> exportReport("alerts"));

        summaryButton.addActionListener(e -> exportReport("summary"));

        refreshReport();
    }

    public void refreshReport() {

        setButtonsEnabled(false);

        statusLabel.setText("Loading report...");

        SwingWorker<String, Void> worker =
                new SwingWorker<>() {

                    @Override
                    protected String doInBackground()
                            throws Exception {

                        return reportService.generateSummary();
                    }

                    @Override
                    protected void done() {

                        try {

                            reportArea.setText(get());
                            reportArea.setCaretPosition(0);

                            statusLabel.setText("Report updated.");

                        } catch (Exception e) {

                            statusLabel.setText(
                                    "Unable to load report.");

                            showError(e);

                        } finally {

                            setButtonsEnabled(true);
                        }
                    }
                };

        worker.execute();
    }

    private void exportReport(String type) {

        String extension = type.equals("summary")
                ? "txt" : "csv";

        JFileChooser chooser = new JFileChooser();

        chooser.setFileFilter(
                new FileNameExtensionFilter(
                        extension.toUpperCase() + " File",
                        extension));

        chooser.setSelectedFile(
                new java.io.File(
                        "nids_" + type + "." + extension));

        if (chooser.showSaveDialog(this)
                != JFileChooser.APPROVE_OPTION) {

            return;
        }

        String filename =
                chooser.getSelectedFile().getAbsolutePath();

        if (!filename.toLowerCase(java.util.Locale.ROOT)
                .endsWith("." + extension)) {

            filename += "." + extension;
        }

        Path file = Path.of(filename);

        if (java.nio.file.Files.exists(file)) {

            int choice = JOptionPane.showConfirmDialog(
                    this,
                    "File already exists. Overwrite?",
                    "Confirm Export",
                    JOptionPane.YES_NO_OPTION);

            if (choice != JOptionPane.YES_OPTION) {
                return;
            }
        }

        setButtonsEnabled(false);

        statusLabel.setText("Exporting report...");

        SwingWorker<Void, Void> worker =
                new SwingWorker<>() {

                    @Override
                    protected Void doInBackground()
                            throws Exception {

                        switch (type) {

                            case "packets":
                                reportService.exportPackets(file);
                                break;

                            case "alerts":
                                reportService.exportAlerts(file);
                                break;

                            case "summary":
                                reportService.exportSummary(file);
                                break;

                            default:
                                throw new IllegalArgumentException(
                                        "Unknown report type.");
                        }

                        return null;
                    }

                    @Override
                    protected void done() {

                        try {

                            get();

                            statusLabel.setText("Export completed.");

                            JOptionPane.showMessageDialog(
                                    ReportsPanel.this,
                                    "Report saved successfully:\n" + file
                            );

                        } catch (Exception e) {

                            statusLabel.setText("Export failed.");

                            showError(e);

                        } finally {

                            setButtonsEnabled(true);
                        }
                    }
                };

        worker.execute();
    }

    private void setButtonsEnabled(boolean enabled) {

        refreshButton.setEnabled(enabled);
        packetsButton.setEnabled(enabled);
        alertsButton.setEnabled(enabled);
        summaryButton.setEnabled(enabled);
    }

    private void showError(Exception e) {

        Throwable cause = e.getCause() == null
                ? e : e.getCause();

        JOptionPane.showMessageDialog(
                this,
                cause.getMessage(),
                "Report Error",
                JOptionPane.ERROR_MESSAGE
        );
    }
}