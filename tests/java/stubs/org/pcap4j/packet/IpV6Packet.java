package org.pcap4j.packet;
import java.net.InetAddress;
public class IpV6Packet extends Base { final InetAddress s,d; public IpV6Packet(InetAddress s,InetAddress d){this.s=s;this.d=d;}
  public IpV6Header getHeader(){return new IpV6Header();}
  public class IpV6Header { public InetAddress getSrcAddr(){return s;} public InetAddress getDstAddr(){return d;} } }
