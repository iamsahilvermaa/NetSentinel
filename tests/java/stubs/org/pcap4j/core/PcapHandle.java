package org.pcap4j.core;
import org.pcap4j.packet.namednumber.DataLinkType;
import java.io.ByteArrayOutputStream;
import java.sql.Timestamp;
import java.util.*;
/** Simulated handle that returns REAL raw frames (like pcap_next does), so the backend's own parser is exercised. */
public class PcapHandle implements AutoCloseable {
    public enum BlockingMode { BLOCKING, NONBLOCKING }
    private final Deque<byte[]> script = new ArrayDeque<>();
    private long lastHeartbeat = 0; private long ts;
    private boolean open = true;
    private final int dlt;
    PcapHandle(int dlt) { this.dlt=dlt; build(); }

    static byte[] ip(String s){ String[] p=s.split("\\."); byte[] b=new byte[4]; for(int i=0;i<4;i++) b[i]=(byte)Integer.parseInt(p[i]); return b; }
    static byte[] mac(String s){ String[] p=s.split(":"); byte[] b=new byte[6]; for(int i=0;i<6;i++) b[i]=(byte)Integer.parseInt(p[i],16); return b; }
    static void u16(ByteArrayOutputStream o,int v){ o.write(v>>8); o.write(v); }
    static byte[] eth(String srcMac,int type,byte[] payload){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        o.writeBytes(mac("ff:ee:dd:cc:bb:aa")); o.writeBytes(mac(srcMac)); u16(o,type); o.writeBytes(payload);
        return o.toByteArray();
    }
    static byte[] ipv4(int proto,String src,String dst,byte[] l4){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        o.write(0x45); o.write(0); u16(o,20+l4.length); u16(o,1); u16(o,0x4000); o.write(64); o.write(proto); u16(o,0);
        o.writeBytes(ip(src)); o.writeBytes(ip(dst)); o.writeBytes(l4);
        return o.toByteArray();
    }
    static byte[] tcp(int sp,int dp,int flags){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        u16(o,sp); u16(o,dp); o.writeBytes(new byte[8]); o.write(0x50); o.write(flags); u16(o,65535); u16(o,0); u16(o,0);
        return o.toByteArray();
    }
    static byte[] udp(int sp,int dp,byte[] payload){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        u16(o,sp); u16(o,dp); u16(o,8+payload.length); u16(o,0); o.writeBytes(payload);
        return o.toByteArray();
    }
    static byte[] dnsQuery(String name){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        u16(o,0x1234); u16(o,0x0100); u16(o,1); u16(o,0); u16(o,0); u16(o,0);
        for(String l:name.split("\\.")){ o.write(l.length()); o.writeBytes(l.getBytes()); }
        o.write(0); u16(o,1); u16(o,1);
        return o.toByteArray();
    }
    private static byte[] mk(String kind,String src,String dst,int sp,int dp,int flags,String... dns){
        String m="aa:bb:cc:00:00:"+String.format("%02x",Math.abs(src.hashCode())%256);
        switch(kind){
          case "tcp": return eth(m,0x0800,ipv4(6,src,dst,tcp(sp,dp,flags)));
          case "udp": return eth(m,0x0800,ipv4(17,src,dst,udp(sp,dp,new byte[4])));
          default:    return eth(m,0x0800,ipv4(17,src,dst,udp(sp,53,dnsQuery(dns[0]))));
        }
    }
    private static byte[] arp(String senderIp,String senderMac){
        ByteArrayOutputStream o=new ByteArrayOutputStream();
        u16(o,1); u16(o,0x0800); o.write(6); o.write(4); u16(o,2);
        o.writeBytes(mac(senderMac)); o.writeBytes(ip(senderIp)); o.writeBytes(mac("ff:ee:dd:cc:bb:aa")); o.writeBytes(ip("192.168.1.10"));
        return eth(senderMac,0x0806,o.toByteArray());
    }
    private void build(){
        for(int i=0;i<5;i++) script.add(mk("tcp","192.168.1.10","93.184.216.34",50000+i,443,0x02));
        script.add(mk("dns","192.168.1.10","8.8.8.8",53000,53,0,"example.com"));
        script.add(mk("dns","192.168.1.10","8.8.8.8",53001,53,0,"blocked.example"));
        for(int i=0;i<16;i++) script.add(mk("tcp","10.0.0.5","10.0.0.9",40000,1000+i,0x02));
        script.add(mk("udp","192.168.1.20","192.168.1.1",6000,4444,0));
        script.add(arp("192.168.1.1","de:ad:be:ef:00:01"));
    }
    public DataLinkType getDlt(){ return new DataLinkType(dlt); }
    public void setBlockingMode(BlockingMode m) throws PcapNativeException, NotOpenException { if(!open) throw new NotOpenException("closed"); }
    public byte[] getNextRawPacket() throws NotOpenException {
        if(!open) throw new NotOpenException("closed");
        ts=System.currentTimeMillis();
        if(dlt!=1) { if(ts-lastHeartbeat>300){ lastHeartbeat=ts; return new byte[40]; } return null; }
        if(!script.isEmpty()) return script.poll();
        if(ts-lastHeartbeat>300){ lastHeartbeat=ts; return mk("udp","192.0.2.100","192.168.1.10",5000,5001,0); }
        return null;
    }
    public Timestamp getTimestamp(){ return new Timestamp(ts); }
    @Override public void close(){ open=false; }
}
