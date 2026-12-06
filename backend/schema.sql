-- Run inside nids_db; create the database separately if needed.
CREATE TABLE IF NOT EXISTS packets (
 id BIGSERIAL PRIMARY KEY, source_ip VARCHAR(45), destination_ip VARCHAR(45),
 protocol VARCHAR(20), source_port INTEGER, destination_port INTEGER,
 packet_size INTEGER, packet_time TIMESTAMPTZ NOT NULL, tcp_flags VARCHAR(100)
);
CREATE TABLE IF NOT EXISTS security_alerts (
 id BIGSERIAL PRIMARY KEY, alert_type VARCHAR(50), severity VARCHAR(20),
 source_ip VARCHAR(45), destination_ip VARCHAR(45), message TEXT,
 alert_time TIMESTAMPTZ NOT NULL
);
