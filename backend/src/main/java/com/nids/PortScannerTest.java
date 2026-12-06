package com.nids;

import com.nids.model.PortScanResult;
import com.nids.service.PortScannerService;

import java.util.List;

public class PortScannerTest {

    public static void main(String[] args) {

        PortScannerService scanner = new PortScannerService();

        System.out.println("Scanning localhost...");

        List<PortScanResult> results =
                scanner.scanCommonPorts();

        scanner.displayResults(results);
    }
}