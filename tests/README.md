# NetSentinel tests

## 1. Java API integration tests (68 checks) — `tests/java/run.sh`
Boots the real `LocalApi` + capture/IDS/DNS/firewall services against stub `Gson`/`Pcap4J` classes and a simulated adapter
(`fake0` emits a port scan, DNS queries, ARP, UDP on a watched port, and traffic for a blocklisted IP; `broken0` fails to open).
PostgreSQL is deliberately absent, so the DB-down paths are tested too. Needs only a JDK 17+ (no Maven download).

## 2. Browser end-to-end tests (80 checks) — `tests/browser/e2e.js`
Playwright + headless Chromium against the built React UI, with `/api` proxied to the running Java API (same as `vite.config.js`).
Covers sidebar (scroll, toggle, drawer, Esc/backdrop/close, persistence, resize), all 11 pages, monitoring, filters, CSV export,
DNS watchlist, firewall CRUD, port scanner, settings round-trip, reports/DB-down errors, and offline mode.

    # terminal 1 (backend with the stubs; see tests/java/run.sh for the javac line), simulated adapter:
    #   java -cp <out-dir> com.nids.Main
    # terminal 2:
    npm i -D playwright esbuild && npx playwright install chromium
    npx esbuild NetSentinel-React/src/main.jsx --bundle --outdir=dist-test --entry-names=app --loader:.js=jsx --jsx=transform --format=esm --define:process.env.NODE_ENV='"production"'
    # copy index.html into dist-test, replacing the module <script> with: <link rel="stylesheet" href="/app.css"><script type="module" src="/app.js"></script>
    node tests/browser/e2e.js dist-test full
