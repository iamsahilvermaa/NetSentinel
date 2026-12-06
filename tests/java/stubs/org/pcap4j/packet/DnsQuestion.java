package org.pcap4j.packet;
public class DnsQuestion { final String n; public DnsQuestion(String n){this.n=n;}
  public QName getQName(){return new QName();} public QType getQType(){return new QType();}
  public class QName { public String getName(){return n;} } public static class QType { @Override public String toString(){return "A";} } }
