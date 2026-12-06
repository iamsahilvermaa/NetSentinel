package org.pcap4j.packet;
public class TcpPacket extends Base { final int sp,dp; final String f; public TcpPacket(int sp,int dp,String f){this.sp=sp;this.dp=dp;this.f=f;}
  public TcpHeader getHeader(){return new TcpHeader();}
  public class TcpHeader { public Port getSrcPort(){return new Port(sp);} public Port getDstPort(){return new Port(dp);}
    public boolean getSyn(){return f.contains("S");} public boolean getAck(){return f.contains("A");} public boolean getRst(){return f.contains("R");}
    public boolean getPsh(){return f.contains("P");} public boolean getUrg(){return f.contains("U");} public boolean getFin(){return f.contains("F");} } }
