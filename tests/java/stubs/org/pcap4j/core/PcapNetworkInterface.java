package org.pcap4j.core;
public class PcapNetworkInterface {
    public enum PromiscuousMode { PROMISCUOUS, NONPROMISCUOUS }
    private final String name,desc; private final boolean broken,loop; private final int dlt;
    PcapNetworkInterface(String n,String d,boolean b,boolean l){this(n,d,b,l,1);}
    PcapNetworkInterface(String n,String d,boolean b,boolean l,int dlt){name=n;desc=d;broken=b;loop=l;this.dlt=dlt;}
    public String getName(){return name;} public String getDescription(){return desc;}
    public boolean isLoopBack(){return loop;} public boolean isUp(){return true;} public boolean isRunning(){return true;}
    public PcapHandle openLive(int snap,PromiscuousMode m,int timeout) throws PcapNativeException {
        Pcaps.OPENED.add(name);
        if(broken||Boolean.getBoolean("stub.allfail")) throw new PcapNativeException("Npcap is not installed (simulated)");
        return new PcapHandle(dlt);
    }
}
