package com.nids.repository;

import com.nids.database.DatabaseConnection;
import com.nids.model.PacketInfo;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class PacketRepository {

    public void savePacket(Connection connection, PacketInfo packet)
            throws SQLException {

        String sql = """
                INSERT INTO packets
                (source_ip, destination_ip, protocol,
                 source_port, destination_port,
                 packet_size, packet_time, tcp_flags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """;

        try (PreparedStatement ps = connection.prepareStatement(sql)) {

            ps.setString(1, packet.getSourceIP());
            ps.setString(2, packet.getDestinationIP());
            ps.setString(3, packet.getProtocol());
            ps.setInt(4, packet.getSourcePort());
            ps.setInt(5, packet.getDestinationPort());
            ps.setInt(6, packet.getPacketSize());
            ps.setTimestamp(7, new Timestamp(packet.getTimestamp()));
            ps.setString(8, packet.getTcpFlags());

            ps.executeUpdate();
        }
    }

    public List<PacketInfo> getRecentPackets() throws SQLException {

        List<PacketInfo> packets = new ArrayList<>();

        String sql = """
                SELECT * FROM packets
                ORDER BY id DESC
                LIMIT 1000
                """;

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            while (rs.next()) {

                PacketInfo packet = new PacketInfo(
                        rs.getString("source_ip"),
                        rs.getString("destination_ip"),
                        rs.getString("protocol"),
                        rs.getInt("source_port"),
                        rs.getInt("destination_port"),
                        rs.getInt("packet_size"),
                        rs.getTimestamp("packet_time").getTime(),
                        rs.getString("tcp_flags")
                );

                packets.add(packet);
            }
        }

        return packets;
    }

    public long getTotalPackets() throws SQLException {

        String sql = "SELECT COUNT(*) FROM packets";

        try (Connection connection = DatabaseConnection.getConnection();
             PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {

            if (rs.next()) {
                return rs.getLong(1);
            }
        }

        return 0;
    }
}