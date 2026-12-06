package org.pcap4j.packet;
public interface Packet {
    <T extends Packet> boolean contains(Class<T> c);
    <T extends Packet> T get(Class<T> c);
    int length();
}
