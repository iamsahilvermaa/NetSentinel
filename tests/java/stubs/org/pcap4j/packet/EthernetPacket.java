package org.pcap4j.packet;
public class EthernetPacket extends Base { final String mac; public EthernetPacket(String mac){this.mac=mac;}
  public EthernetHeader getHeader(){return new EthernetHeader();}
  public class EthernetHeader { public Mac getSrcAddr(){return new Mac(mac);} } }
