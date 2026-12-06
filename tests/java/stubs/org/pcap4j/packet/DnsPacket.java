package org.pcap4j.packet;
import java.util.*;
public class DnsPacket extends Base { final List<DnsQuestion> q; public DnsPacket(String... names){q=new ArrayList<>(); for(String n:names)q.add(new DnsQuestion(n));}
  public DnsHeader getHeader(){return new DnsHeader();}
  public class DnsHeader { public List<DnsQuestion> getQuestions(){return q;} } }
