package org.pcap4j.packet;
import java.util.*;
public abstract class Base implements Packet {
    public static class Port { final int v; public Port(int v){this.v=v;} public int valueAsInt(){return v;} }
    public static class Mac { final String s; public Mac(String s){this.s=s;} @Override public String toString(){return s;} }
    public Map<Class<?>,Packet> layers = new HashMap<>();
    protected int len = 60;
    @SuppressWarnings("unchecked") public <T extends Packet> boolean contains(Class<T> c){ return layers.containsKey(c); }
    @SuppressWarnings("unchecked") public <T extends Packet> T get(Class<T> c){ return (T)layers.get(c); }
    public int length(){ return len; }
}
