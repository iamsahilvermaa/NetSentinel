import com.nids.util.RawPacketParser;
import com.nids.util.RawPacketParser.Parsed;

/** Unit tests of the byte-level decoder using hand-built and real-world style frames. */
public class RawPacketParserTest {
    static int pass=0, fail=0;
    static void check(String n, boolean ok, String d){ if(ok){pass++;System.out.println("  PASS  "+n);} else {fail++;System.out.println("  FAIL  "+n+"   -> "+d);} }
    static byte[] hex(String h){ h=h.replaceAll("\\s",""); byte[] b=new byte[h.length()/2]; for(int i=0;i<b.length;i++) b[i]=(byte)Integer.parseInt(h.substring(2*i,2*i+2),16); return b; }
    static byte[] cat(byte[]... a){ int n=0; for(byte[] x:a) n+=x.length; byte[] r=new byte[n]; int o=0; for(byte[] x:a){System.arraycopy(x,0,r,o,x.length);o+=x.length;} return r; }

    public static void main(String[] args){
        // Real DNS query frame for www.google.com (A), 192.168.1.5 -> 192.168.1.1, Ethernet
        byte[] dns = hex("001122334455 aabbccddeeff 0800"
          + "4500003c1c4600004011 0000 c0a80105 c0a80101"
          + "d4310035002800 00"
          + "abcd01000001000000000000 03777777 06676f6f676c65 03636f6d 00 0001 0001");
        Parsed p=RawPacketParser.parse(dns,1);
        check("Ethernet+IPv4+UDP: IPs", p.sourceIp.equals("192.168.1.5")&&p.destinationIp.equals("192.168.1.1"), p.sourceIp+" "+p.destinationIp);
        check("UDP protocol and ports 54321 -> 53", p.protocol.equals("UDP")&&p.sourcePort==0xd431&&p.destinationPort==53, p.protocol+" "+p.sourcePort+" "+p.destinationPort);
        check("MAC addresses", p.srcMac.equals("aa:bb:cc:dd:ee:ff")&&p.dstMac.equals("00:11:22:33:44:55"), p.srcMac);
        var q=p.dnsQuestions();
        check("DNS question www.google.com type A", q.size()==1&&q.get(0).name().equals("www.google.com")&&q.get(0).type().equals("A"), q.toString());

        // TCP SYN to 443 with Ethernet padding after the IP packet
        byte[] syn = hex("001122334455 aabbccddeeff 0800 45000028000040004006 0000 c0a80105 5db8d822"
          + "c3500 1bb 00000000 00000000 5002 faf0 0000 0000" .replace(" ","")
          + "0000000000000000");
        p=RawPacketParser.parse(syn,1);
        check("TCP SYN: ports 50000 -> 443, flags SYN, size from header", p.protocol.equals("TCP")&&p.sourcePort==50000&&p.destinationPort==443&&p.tcpFlags.equals("SYN"), p.protocol+" "+p.sourcePort+" "+p.destinationPort+" "+p.tcpFlags);
        check("TCP destination 93.184.216.34", p.destinationIp.equals("93.184.216.34"), p.destinationIp);

        // TCP PSH+ACK flags order
        byte[] pshack = syn.clone(); pshack[14+20+13]=0x18;
        check("TCP flags ACK PSH", RawPacketParser.parse(pshack,1).tcpFlags.equals("ACK PSH"), RawPacketParser.parse(pshack,1).tcpFlags);

        // ICMP echo
        byte[] icmp = hex("001122334455 aabbccddeeff 0800 4500001c000000004001 0000 c0a80105 08080808 0800f7ff00010001");
        p=RawPacketParser.parse(icmp,1);
        check("ICMP echo: ICMPV4, no ports", p.protocol.equals("ICMPV4")&&p.sourcePort==-1&&p.destinationIp.equals("8.8.8.8"), p.protocol+" "+p.destinationIp);

        // VLAN-tagged TCP
        byte[] vlan = cat(hex("001122334455 aabbccddeeff 8100 0064"), java.util.Arrays.copyOfRange(syn,12,syn.length));
        p=RawPacketParser.parse(vlan,1);
        check("802.1Q VLAN tag is skipped", p.protocol.equals("TCP")&&p.destinationPort==443, p.protocol+" "+p.destinationPort);

        // IPv6 UDP with a hop-by-hop extension header
        byte[] v6 = hex("001122334455 aabbccddeeff 86dd 60000000 0014 00 40"
          + "fe800000000000000000000000000001 20010db8000000000000000000000002"
          + "11 00 010000000000" // hop-by-hop: next=UDP(17), len 0 -> 8 bytes
          + "1f90 0035 0008 0000".replace(" ",""));
        // fix payload length: 8 (ext) + 8 (udp) = 16
        v6[18]=0; v6[19]=16;
        p=RawPacketParser.parse(v6,1);
        check("IPv6 + extension header -> UDP ports", p.protocol.equals("UDP")&&p.sourcePort==8080&&p.destinationPort==53, p.protocol+" "+p.sourcePort+" "+p.destinationPort);
        check("IPv6 addresses", p.sourceIp.equals("fe80:0:0:0:0:0:0:1")&&p.destinationIp.equals("2001:db8:0:0:0:0:0:2"), p.sourceIp+" "+p.destinationIp);

        // ARP request
        byte[] arp = hex("ffffffffffff aabbccddeeff 0806 0001 0800 06 04 0001 aabbccddeeff c0a80105 000000000000 c0a80101");
        p=RawPacketParser.parse(arp,1);
        check("ARP: protocol ARP, sender IP and MAC", p.protocol.equals("ARP")&&p.arp&&p.arpSenderIp.equals("192.168.1.5")&&p.arpSenderMac.equals("aa:bb:cc:dd:ee:ff"), p.protocol+" "+p.arpSenderIp);

        // Loopback (DLT 0) and raw IP (DLT 101)
        byte[] ip = java.util.Arrays.copyOfRange(syn,14,14+40);
        p=RawPacketParser.parse(cat(hex("02000000"),ip),0);
        check("Npcap loopback (DLT 0) IPv4", p.protocol.equals("TCP")&&p.destinationPort==443, p.protocol);
        p=RawPacketParser.parse(ip,101);
        check("Raw IP (DLT 101)", p.protocol.equals("TCP")&&p.sourceIp.equals("192.168.1.5"), p.protocol);

        // Garbage / truncated / unsupported
        check("truncated frame does not throw and stays OTHER", RawPacketParser.parse(hex("0011223344"),1).protocol.equals("OTHER"), "");
        check("null frame safe", RawPacketParser.parse(null,1).protocol.equals("OTHER"), "");
        check("unsupported link type 105 -> not supported", !RawPacketParser.isSupportedLinkType(105)&&RawPacketParser.isSupportedLinkType(1), "");
        check("LLDP frame stays OTHER with '-' IPs (expected)", RawPacketParser.parse(hex("0180c200000e aabbccddeeff 88cc 0000"),1).sourceIp.equals("-"), "");
        byte[] random=new byte[200]; new java.util.Random(7).nextBytes(random);
        boolean ok=true; for(int d: new int[]{0,1,12,101,113}) try{ RawPacketParser.parse(random,d);}catch(Throwable t){ok=false;}
        check("random bytes never throw (all link types)", ok, "");
        System.out.println("\nRESULT: "+pass+" passed, "+fail+" failed"); System.exit(fail==0?0:1);
    }
}
