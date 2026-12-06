package org.pcap4j.packet;
public class UdpPacket extends Base { final int sp,dp; public UdpPacket(int sp,int dp){this.sp=sp;this.dp=dp;}
  public UdpHeader getHeader(){return new UdpHeader();}
  public class UdpHeader { public Port getSrcPort(){return new Port(sp);} public Port getDstPort(){return new Port(dp);} } }
