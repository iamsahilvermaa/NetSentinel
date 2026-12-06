package org.pcap4j.packet;
import java.net.InetAddress;
public class ArpPacket extends Base { final InetAddress ip; final String mac; public ArpPacket(InetAddress ip,String mac){this.ip=ip;this.mac=mac;}
  public ArpHeader getHeader(){return new ArpHeader();}
  public class ArpHeader { public InetAddress getSrcProtocolAddr(){return ip;} public Mac getSrcHardwareAddr(){return new Mac(mac);} } }
