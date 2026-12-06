package com.nids.util;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Decodes captured frames straight from their raw bytes.
 *
 * Pcap4J's own decoder silently falls back to an "unknown" packet when its
 * packet-factory setup is not available at runtime (which shows up as
 * protocol OTHER with "-" addresses). Reading the bytes ourselves removes
 * that dependency: Ethernet (also VLAN tagged), BSD/Npcap loopback, raw IP
 * and Linux "cooked" captures are supported, with IPv4, IPv6, ARP, TCP, UDP,
 * ICMP and DNS questions decoded.
 */
public final class RawPacketParser {

    public static final int DLT_NULL = 0;
    public static final int DLT_EN10MB = 1;
    public static final int DLT_RAW_12 = 12;
    public static final int DLT_RAW_14 = 14;
    public static final int DLT_RAW = 101;
    public static final int DLT_LINUX_SLL = 113;

    private RawPacketParser() {
    }

    public static boolean isSupportedLinkType(int dlt) {
        return dlt == DLT_NULL || dlt == DLT_EN10MB || dlt == DLT_RAW_12
                || dlt == DLT_RAW_14 || dlt == DLT_RAW || dlt == DLT_LINUX_SLL;
    }

    public static String linkTypeName(int dlt) {
        return switch (dlt) {
            case DLT_NULL -> "Loopback (DLT 0)";
            case DLT_EN10MB -> "Ethernet (DLT 1)";
            case DLT_RAW_12, DLT_RAW_14, DLT_RAW -> "Raw IP (DLT " + dlt + ")";
            case DLT_LINUX_SLL -> "Linux cooked (DLT 113)";
            case 105 -> "Raw 802.11 Wi-Fi (DLT 105)";
            case 127 -> "802.11 + radiotap (DLT 127)";
            default -> "DLT " + dlt;
        };
    }

    /** One decoded DNS question. */
    public record DnsQuestionInfo(String name, String type) {
    }

    /** Result of decoding one frame. Plain data, no Pcap4J types. */
    public static final class Parsed {
        public boolean ipFound;
        public boolean arp;
        public String srcMac = "-";
        public String dstMac = "-";
        public String sourceIp = "-";
        public String destinationIp = "-";
        public String protocol = "OTHER";
        public int sourcePort = -1;
        public int destinationPort = -1;
        public String tcpFlags = "-";
        public String arpSenderIp = "-";
        public String arpSenderMac = "-";

        private byte[] data;
        private int payloadStart = -1;
        private int payloadEnd = -1;

        /** True when the frame was understood (IP or ARP). */
        public boolean decoded() {
            return ipFound || arp;
        }

        /** Questions of a DNS query carried in a UDP datagram, or an empty list. */
        public List<DnsQuestionInfo> dnsQuestions() {

            if (!"UDP".equals(protocol) || payloadStart < 0) {
                return Collections.emptyList();
            }

            return parseDnsQuestions(data, payloadStart, payloadEnd);
        }
    }

    public static Parsed parse(byte[] d, int dlt) {

        Parsed p = new Parsed();
        p.data = d;

        if (d == null) {
            return p;
        }

        try {
            parseFrame(d, dlt, p);
        } catch (RuntimeException e) {
            // Truncated or malformed frame: keep whatever was decoded so far.
        }

        return p;
    }

    private static void parseFrame(byte[] d, int dlt, Parsed p) {

        int offset;
        int etherType;

        switch (dlt) {

            case DLT_EN10MB -> {

                if (d.length < 14) {
                    return;
                }

                p.dstMac = mac(d, 0);
                p.srcMac = mac(d, 6);

                etherType = u16(d, 12);
                offset = 14;

                // 802.1Q / 802.1ad VLAN tags
                int guard = 0;

                while ((etherType == 0x8100 || etherType == 0x88A8
                        || etherType == 0x9100) && guard++ < 3
                        && offset + 4 <= d.length) {

                    etherType = u16(d, offset + 2);
                    offset += 4;
                }
            }

            case DLT_NULL -> {

                if (d.length < 4) {
                    return;
                }

                // The address family is stored in the capturing host's byte order.
                int fam = (d[0] & 0xFF) | (d[1] & 0xFF) << 8
                        | (d[2] & 0xFF) << 16 | (d[3] & 0xFF) << 24;

                if (fam > 0xFFFF || fam < 0) {
                    fam = (d[3] & 0xFF) | (d[2] & 0xFF) << 8
                            | (d[1] & 0xFF) << 16 | (d[0] & 0xFF) << 24;
                }

                offset = 4;
                etherType = fam == 2 ? 0x0800
                        : (fam == 10 || fam == 23 || fam == 24
                        || fam == 28 || fam == 30) ? 0x86DD : 0;
            }

            case DLT_RAW, DLT_RAW_12, DLT_RAW_14 -> {

                if (d.length < 1) {
                    return;
                }

                offset = 0;

                int version = (d[0] & 0xFF) >> 4;
                etherType = version == 4 ? 0x0800 : version == 6 ? 0x86DD : 0;
            }

            case DLT_LINUX_SLL -> {

                if (d.length < 16) {
                    return;
                }

                p.srcMac = mac(d, 6);
                etherType = u16(d, 14);
                offset = 16;
            }

            default -> {
                return;
            }
        }

        switch (etherType) {
            case 0x0800 -> parseIpv4(d, offset, p);
            case 0x86DD -> parseIpv6(d, offset, p);
            case 0x0806 -> parseArp(d, offset, p);
            default -> {
            }
        }
    }

    private static void parseIpv4(byte[] d, int o, Parsed p) {

        if (d.length < o + 20 || (d[o] & 0xFF) >> 4 != 4) {
            return;
        }

        int ihl = (d[o] & 0x0F) * 4;

        if (ihl < 20) {
            return;
        }

        p.ipFound = true;
        p.sourceIp = ipv4(d, o + 12);
        p.destinationIp = ipv4(d, o + 16);

        int proto = d[o + 9] & 0xFF;
        int totalLength = u16(d, o + 2);

        // Total length is 0 when the NIC does segmentation offload; and the
        // frame may carry Ethernet padding after the IP packet.
        int end = d.length;

        if (totalLength >= ihl && o + totalLength <= d.length) {
            end = o + totalLength;
        }

        int fragmentOffset = u16(d, o + 6) & 0x1FFF;

        if (fragmentOffset != 0) {
            p.protocol = protocolName(proto);
            return;
        }

        parseTransport(d, o + ihl, end, proto, p);
    }

    private static void parseIpv6(byte[] d, int o, Parsed p) {

        if (d.length < o + 40 || (d[o] & 0xFF) >> 4 != 6) {
            return;
        }

        p.ipFound = true;
        p.sourceIp = ipv6(d, o + 8);
        p.destinationIp = ipv6(d, o + 24);

        int next = d[o + 6] & 0xFF;
        int pos = o + 40;
        int payloadLength = u16(d, o + 4);

        int end = d.length;

        if (payloadLength > 0 && pos + payloadLength <= d.length) {
            end = pos + payloadLength;
        }

        // Walk the extension headers to reach the real transport protocol.
        for (int i = 0; i < 8; i++) {

            if (next == 0 || next == 43 || next == 60) {

                if (pos + 2 > d.length) {
                    return;
                }

                int length = ((d[pos + 1] & 0xFF) + 1) * 8;
                next = d[pos] & 0xFF;
                pos += length;

            } else if (next == 44) {

                if (pos + 8 > d.length) {
                    return;
                }

                int fragOffset = u16(d, pos + 2) >> 3;
                next = d[pos] & 0xFF;
                pos += 8;

                if (fragOffset != 0) {
                    p.protocol = protocolName(next);
                    return;
                }

            } else if (next == 51) {

                if (pos + 2 > d.length) {
                    return;
                }

                int length = ((d[pos + 1] & 0xFF) + 2) * 4;
                next = d[pos] & 0xFF;
                pos += length;

            } else {
                break;
            }
        }

        parseTransport(d, pos, end, next, p);
    }

    private static void parseTransport(byte[] d, int pos, int end,
                                       int proto, Parsed p) {

        p.protocol = protocolName(proto);

        if (proto == 6) {

            if (pos + 4 <= end) {
                p.sourcePort = u16(d, pos);
                p.destinationPort = u16(d, pos + 2);
            }

            if (pos + 14 <= end) {

                int flags = d[pos + 13] & 0xFF;
                StringBuilder sb = new StringBuilder();

                if ((flags & 0x02) != 0) sb.append("SYN ");
                if ((flags & 0x10) != 0) sb.append("ACK ");
                if ((flags & 0x04) != 0) sb.append("RST ");
                if ((flags & 0x08) != 0) sb.append("PSH ");
                if ((flags & 0x20) != 0) sb.append("URG ");
                if ((flags & 0x01) != 0) sb.append("FIN ");

                String text = sb.toString().trim();
                p.tcpFlags = text.isEmpty() ? "-" : text;
            }

        } else if (proto == 17) {

            if (pos + 4 <= end) {
                p.sourcePort = u16(d, pos);
                p.destinationPort = u16(d, pos + 2);
            }

            if (pos + 8 <= end) {
                p.payloadStart = pos + 8;
                p.payloadEnd = end;
            }
        }
    }

    private static void parseArp(byte[] d, int o, Parsed p) {

        if (d.length < o + 28) {
            return;
        }

        int hardwareLength = d[o + 4] & 0xFF;
        int protocolLength = d[o + 5] & 0xFF;

        if (hardwareLength != 6 || protocolLength != 4) {
            return;
        }

        p.arp = true;
        p.protocol = "ARP";
        p.arpSenderMac = mac(d, o + 8);
        p.arpSenderIp = ipv4(d, o + 14);
    }

    private static String protocolName(int proto) {
        return switch (proto) {
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 1 -> "ICMPV4";
            case 58 -> "ICMPV6";
            default -> "OTHER";
        };
    }

    // ------------------------------------------------------------------ DNS

    static List<DnsQuestionInfo> parseDnsQuestions(byte[] d, int start, int end) {

        List<DnsQuestionInfo> result = new ArrayList<>();

        try {

            if (end - start < 12) {
                return result;
            }

            int flags = u16(d, start + 2);

            // Only queries (QR bit clear) carry the questions we report.
            if ((flags & 0x8000) != 0) {
                return result;
            }

            int count = Math.min(u16(d, start + 4), 16);
            int pos = start + 12;

            for (int i = 0; i < count; i++) {

                StringBuilder name = new StringBuilder();
                boolean ended = false;

                while (pos < end) {

                    int len = d[pos] & 0xFF;

                    if (len == 0) {
                        pos++;
                        ended = true;
                        break;
                    }

                    // Compression pointers do not occur in queries; stop safely.
                    if ((len & 0xC0) != 0 || pos + 1 + len > end) {
                        return result;
                    }

                    if (name.length() > 0) {
                        name.append('.');
                    }

                    for (int k = 0; k < len; k++) {
                        name.append((char) (d[pos + 1 + k] & 0xFF));
                    }

                    pos += 1 + len;

                    if (name.length() > 253) {
                        return result;
                    }
                }

                if (!ended || pos + 4 > end) {
                    return result;
                }

                int type = u16(d, pos);
                pos += 4;

                if (name.length() > 0) {
                    result.add(new DnsQuestionInfo(name.toString(), dnsType(type)));
                }
            }

        } catch (RuntimeException e) {
            // malformed DNS payload: return what was read
        }

        return result;
    }

    private static String dnsType(int type) {
        return switch (type) {
            case 1 -> "A";
            case 2 -> "NS";
            case 5 -> "CNAME";
            case 6 -> "SOA";
            case 12 -> "PTR";
            case 15 -> "MX";
            case 16 -> "TXT";
            case 28 -> "AAAA";
            case 33 -> "SRV";
            case 65 -> "HTTPS";
            case 255 -> "ANY";
            default -> "TYPE" + type;
        };
    }

    // -------------------------------------------------------------- helpers

    private static int u16(byte[] d, int i) {
        return (d[i] & 0xFF) << 8 | (d[i + 1] & 0xFF);
    }

    private static String ipv4(byte[] d, int i) {
        return (d[i] & 0xFF) + "." + (d[i + 1] & 0xFF) + "."
                + (d[i + 2] & 0xFF) + "." + (d[i + 3] & 0xFF);
    }

    private static String ipv6(byte[] d, int i) {

        byte[] address = new byte[16];
        System.arraycopy(d, i, address, 0, 16);

        try {
            return InetAddress.getByAddress(address).getHostAddress();
        } catch (Exception e) {
            return "-";
        }
    }

    private static String mac(byte[] d, int i) {

        StringBuilder sb = new StringBuilder(17);

        for (int k = 0; k < 6; k++) {

            if (k > 0) {
                sb.append(':');
            }

            sb.append(String.format("%02x", d[i + k] & 0xFF));
        }

        return sb.toString();
    }
}
