package org.pcap4j.packet;
import java.net.InetAddress;
public class IpV4Packet extends Base { final InetAddress s,d; public IpV4Packet(InetAddress s,InetAddress d){this.s=s;this.d=d;}
  public IpV4Header getHeader(){return new IpV4Header();}
  public class IpV4Header { public InetAddress getSrcAddr(){return s;} public InetAddress getDstAddr(){return d;} } }
