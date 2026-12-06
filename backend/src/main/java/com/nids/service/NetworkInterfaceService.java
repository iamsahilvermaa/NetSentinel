package com.nids.service;

import java.util.List;
import java.util.Scanner;

import org.pcap4j.core.Pcaps;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNativeException;

public class NetworkInterfaceService
    {
        public List<PcapNetworkInterface> displayInterface()
        {
            try {
                //Retrieve available interface
                System.out.println("Searching for network interface...");
                List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
                System.out.println("Total number of devices: " + devices.size());

                int count = 1;

                //Checking weather list is empty
                if (devices.isEmpty()) {
                    System.out.println("No network interfaces found.");
                    return devices;
                }

                //Displaying all interface with serial numbers
                for (PcapNetworkInterface device : devices) {
                    System.out.println(count + ". " + device.getName());
                    System.out.println(device.getDescription());
                    count++;
                }
                return devices;

            } catch(PcapNativeException ex)
                {
                    System.out.println("Failed to retrieve network interfaces: " + ex.getMessage());
                }


                return List.of();
            }


            public PcapNetworkInterface selectedInterface(Scanner sc) {

            List<PcapNetworkInterface> devices = displayInterface();



            if (devices.isEmpty()) {
                return null;
            }

                //Ask user to select an interface
                System.out.print("Select network interface: ");

                if (!sc.hasNextInt()) {
                    System.out.println("Please enter a valid number.");
                    return null;
                }

                //Asking user to select an interface
                int choice = sc.nextInt();

                //Validating the selected choice
                if (choice >= 1 && choice <= devices.size()) {

                    //retrieve the selected interface
                    PcapNetworkInterface selectedDevice = devices.get(choice - 1);
                    System.out.println("Selected device: " + selectedDevice.getDescription());

                    return selectedDevice;
                } else {
                    System.out.println("Invalid interface selection.");
                    return null;
                }
            }
            }



