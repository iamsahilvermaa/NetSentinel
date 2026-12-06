package com.nids;

import com.nids.service.NetworkInterfaceService;
import com.nids.service.PacketCaptureService;
import org.pcap4j.core.PcapNetworkInterface;

import java.util.Scanner;

public class ConsoleMain {

    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);

        NetworkInterfaceService interfaceService =
                new NetworkInterfaceService();

        PcapNetworkInterface selectedDevice =
                interfaceService.selectedInterface(sc);

        if (selectedDevice == null) {

            System.out.println("No interface selected.");
            return;
        }

        PacketCaptureService captureService =
                new PacketCaptureService();

        captureService.getDnsMonitor()
                .addWatchlistDomain("blocked.example");

        captureService.getFirewallService().addRule(
                "192.0.2.100",
                "BLOCK",
                "Test blocklist rule"
        );

        captureService.startCapture(selectedDevice);

        System.out.println("Press ENTER to stop monitoring.");

        try {

            sc.nextLine();
            sc.nextLine();

        } finally {

            captureService.stopCapture();
        }

        System.out.println("NIDS application finished.");
    }
}