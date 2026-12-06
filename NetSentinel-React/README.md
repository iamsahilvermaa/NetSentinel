# NetSentinel — integrated React + Java project
Project made by Sahil Verma (project footer retained).

## Windows startup
Requirements: JDK 17 or newer (JDK 21/25 work too), Maven (or IntelliJ Maven panel), Node.js 22, npm, PostgreSQL and Npcap. Use a network interface you own or are authorized to monitor. API and Vite bind to loopback only; do not expose them to a network.

1. Extract this ZIP. Open `backend/pom.xml` in IntelliJ as Maven project. Reload Maven dependencies; set the project SDK to JDK 17 or newer.
2. PostgreSQL: start the service; reuse your existing `nids_db`. If absent, create it first. Run `backend/schema.sql` in the **nids_db** Query Tool. No data is deleted.
3. In IntelliJ Run > Edit Configurations, select `com.nids.Main`, set environment variable `NIDS_DB_PASSWORD` to your actual PostgreSQL password. Do not commit the password. Run Main. Alternative in a PowerShell terminal inside backend: `$env:NIDS_DB_PASSWORD = 'your_password'` then `mvn compile exec:java`. The API listens at http://127.0.0.1:8080/api/state.
4. Open a second terminal inside `NetSentinel-React`: `npm install` then `npm run dev`. Open http://127.0.0.1:5173 (exact port). The Vite proxy forwards `/api` calls to Java. You should see CONNECTED, not sample records.
5. Live Monitoring: select the actual Wi-Fi/Ethernet interface and Start. Generate authorized normal traffic. Stop when finished. Reports > Refresh Report queries PostgreSQL; export buttons download historical CSV/TXT. Settings are saved by Java under `.nids/settings.properties` in your home directory.

## Quick checks
- Open API state directly, confirm JSON and initial counters.
- Verify adapter list, capture start/stop including idle network, live table and dashboard counts.
- DNS: run `nslookup example.com` while monitoring the relevant interface; only plain UDP DNS supported.
- Port scanner: localhost only; test port 5432 with PostgreSQL running.
- Firewall: add/remove an IP policy; it evaluates captured metadata only and does NOT block traffic.
- Verify stored alerts and packets in pgAdmin; check report exports and settings after restart.
- Stop monitoring before closing the Java process. `ConsoleMain` preserves the original console launcher.

## Integration decisions and limitations
Java's built-in HTTP server + Gson added instead of replacing the project with Spring Boot. Existing service and repository classes retained; live snapshots serialized under a shared lock. Added actual alert persistence, bounded recent packets/alerts, real traffic counters, and capture/storage error messages. Dashboard uses current process lifetime statistics, reports use historical database records. Latest 1000 live packets/alerts displayed; DNS records capped by existing service, IP/domain counts and rules are session-only. Historical alert view loads up to 1000 saved alerts. Graph shows observed nonempty one-second buckets rather than evenly spaced real-time samples. Packet and alert inserts now run on background writer threads (bounded queues); if PostgreSQL is down, captured packets are dropped from storage and the error is shown in the UI, but capture and the dashboard keep working. Plain UDP DNS only, passive device discovery, simulated firewall, localhost scanner, no traffic-spike rule, CSV/TXT only. No authentication for local use; keep services on loopback. The React UI replaces Swing as primary UI; existing ReportsPanel/SettingsPanel remain unused by browser.

## Fixes in this revision
- Sidebar: scrollable on short screens, hamburger toggle (desktop collapse + remembered across reloads), off-canvas drawer on screens <= 900 px that closes via backdrop, Esc, the close button, or choosing a page.
- Build: `maven.compiler.release` lowered from 25 to 17 so the project compiles on any JDK >= 17.
- Capture no longer crawls (~2 packets/s) when the database is unconfigured/down; DB writes and alert writes are asynchronous and no longer run while the shared data lock is held.
- API returns HTTP 400 (not 500/NPE) for missing/invalid fields; firewall rules accept only literal IPv4/IPv6 (normalised), watch domains are validated; large DNS/IP lists are capped in `/api/state`.
- UI: interface list reloads when the API comes up late, readable errors when the proxy/backend is down, port `-1` shown as a dash, optimistic toggles for firewall switches, inputs cleared only after a successful add.

- Live Monitoring now defaults to **All active interfaces**: every non-loopback adapter that is up is captured in parallel into one combined view (adapters that cannot be opened are skipped; an error is shown only if none can be opened). A single adapter can still be chosen from the dropdown.

## Tests
See `tests/README.md` (59 Java API integration tests + 79 browser end-to-end tests). They run against simulated Pcap4J/Gson stubs and a simulated adapter, so **real Npcap capture, a real PostgreSQL database, Maven dependency resolution and `vite build`/dev server were not exercised** in the environment used to produce this revision. Please run the checklist above on your Windows machine.

## Packets show "OTHER" and "-" addresses

Packets are decoded by the backend itself from the raw captured bytes
(`util/RawPacketParser.java`), not by Pcap4J's decoder. Ethernet (incl. VLAN),
Npcap loopback, raw IP and Linux "cooked" captures are supported, with IPv4,
IPv6, ARP, TCP, UDP, ICMP and DNS questions.

* The Live Monitoring page shows a "Capturing on:" line with, for each adapter,
  its link type and how many packets had a readable IP/ARP header.
* The backend console prints the first 3 frames per adapter in hex
  (`[adapter] frame #1 len=... bytes: ...`). If a problem remains, send those lines.
* Adapters with an unreadable link type (raw 802.11, Bluetooth, WAN miniport)
  are skipped; if you pick one directly you get an "unsupported link type" error.
* ARP, LLDP and spanning-tree frames legitimately show "-" for IPs.
