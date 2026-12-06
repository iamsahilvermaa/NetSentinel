package org.pcap4j.core;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
public class Pcaps {
    public static final List<String> OPENED = new CopyOnWriteArrayList<>();
    private static final List<PcapNetworkInterface> DEVS=List.of(
        new PcapNetworkInterface("fake0","Fake test adapter",false,false),
        new PcapNetworkInterface("fake1","Second fake adapter",false,false),
        new PcapNetworkInterface("broken0",null,true,false),
        new PcapNetworkInterface("lo0","Loopback",false,true),
        new PcapNetworkInterface("wifi105","Raw 802.11 adapter",false,false,105));
    public static List<PcapNetworkInterface> findAllDevs() throws PcapNativeException { return DEVS; }
    public static PcapNetworkInterface getDevByName(String n) throws PcapNativeException { for(var d:DEVS) if(d.getName().equals(n)) return d; return null; }
}
