package com.nids.service;

import com.nids.model.PacketInfo;
import com.nids.util.RawPacketParser;

public class PacketAnalyzerService {

    /** Turns a decoded frame into the PacketInfo row used everywhere else. */
    public PacketInfo analyzePacket(RawPacketParser.Parsed parsed,
                                    int packetSize,
                                    long timestamp) {

        return new PacketInfo(
                parsed.sourceIp,
                parsed.destinationIp,
                parsed.protocol,
                parsed.sourcePort,
                parsed.destinationPort,
                packetSize,
                timestamp,
                parsed.tcpFlags
        );
    }
}
