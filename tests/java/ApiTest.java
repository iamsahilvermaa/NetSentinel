import com.nids.api.LocalApi;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.util.*;

public class ApiTest {
    static int pass=0, fail=0;
    static final HttpClient http = HttpClient.newHttpClient();
    static final String BASE="http://127.0.0.1:8080/api/";

    static void check(String name, boolean ok, String detail){
        if(ok){pass++; System.out.println("  PASS  "+name);}
        else {fail++; System.out.println("  FAIL  "+name+"   -> "+detail);}
    }
    static String[] get(String path) throws Exception {
        var r=http.send(HttpRequest.newBuilder(URI.create(BASE+path)).build(),HttpResponse.BodyHandlers.ofString());
        return new String[]{String.valueOf(r.statusCode()),r.body()};
    }
    static String[] post(String path,String body,String ct,String origin) throws Exception {
        var b=HttpRequest.newBuilder(URI.create(BASE+path)).POST(HttpRequest.BodyPublishers.ofString(body));
        if(ct!=null) b.header("Content-Type",ct);
        if(origin!=null) b.header("Origin",origin); // restricted? Origin is allowed
        var r=http.send(b.build(),HttpResponse.BodyHandlers.ofString());
        return new String[]{String.valueOf(r.statusCode()),r.body()};
    }
    static String[] post(String path,String body) throws Exception { return post(path,body,"application/json","http://127.0.0.1:5173"); }
    static boolean has(String[] r,String code,String sub){ return r[0].equals(code)&&r[1].contains(sub); }
    static void sleep(long ms){ try{Thread.sleep(ms);}catch(Exception e){} }

    public static void main(String[] a) throws Exception {
        boolean strictPerf = a.length>0 && a[0].equals("perf-only");
        new LocalApi().start();
        sleep(300);

        System.out.println("== Basics / security");
        String[] st=get("state");
        check("GET /state returns 200 JSON", st[0].equals("200") && st[1].startsWith("{\"running\":false"), st[0]+" "+st[1]);
        check("GET unknown endpoint -> 404", get("nope")[0].equals("404"), "");
        check("POST without JSON content-type -> 415", post("start","{}","text/plain","http://127.0.0.1:5173")[0].equals("415"), "");
        check("Foreign Origin -> 403", post("start","{}","application/json","http://evil.example")[0].equals("403"), "");
        try(Socket s=new Socket("127.0.0.1",8080)){
            s.getOutputStream().write("GET /api/state HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n".getBytes());
            String line=new BufferedReader(new InputStreamReader(s.getInputStream())).readLine();
            check("Foreign Host header -> 403", line!=null&&line.contains("403"), line);
        }
        check("Malformed JSON -> 400", post("scan","{oops")[0].equals("400"), "");
        check("JSON array body -> 400 (not 500)", post("scan","[1,2]")[0].equals("400"), post("scan","[1,2]")[0]);
        check("PUT -> 405", http.send(HttpRequest.newBuilder(URI.create(BASE+"state")).method("PUT",HttpRequest.BodyPublishers.noBody()).build(),HttpResponse.BodyHandlers.ofString()).statusCode()==405,"");

        System.out.println("== Interfaces / validation");
        String[] ifs=get("interfaces");
        check("GET /interfaces lists adapters", has(ifs,"200","fake0")&&ifs[1].contains("Fake test adapter")&&ifs[1].contains("\"label\":\"broken0\""), ifs[1]);
        check("start without id -> 400 (was 500/NPE)", has(post("start","{}"),"400","Missing field: id"), post("start","{}")[1]);
        check("start with unknown interface -> 400", has(post("start","{\"id\":\"zzz\"}"),"400","Interface not found"), "");
        check("scan invalid port 99999 -> 400", has(post("scan","{\"port\":99999}"),"400","Invalid port"), post("scan","{\"port\":99999}")[1]);
        check("scan non-numeric port -> 400", post("scan","{\"port\":\"abc\"}")[0].equals("400"), post("scan","{\"port\":\"abc\"}")[1]);
        check("settings refresh=100 rejected -> 400", has(post("settings","{\"save\":true,\"ids\":true,\"dns\":true,\"devices\":true,\"firewall\":true,\"logs\":false,\"refresh\":100}"),"400","between 500 and 10000"),"");
        check("settings missing field -> 400", has(post("settings","{\"save\":true}"),"400","Missing field"),"");
        check("firewall: 999.1.1.1 rejected", has(post("rules/add","{\"ip\":\"999.1.1.1\",\"action\":\"BLOCK\"}"),"400","valid IPv4"),"");
        check("firewall: hostname rejected (no DNS lookup)", has(post("rules/add","{\"ip\":\"example.com\",\"action\":\"BLOCK\"}"),"400","valid IPv4"),"");
        check("firewall: bad action rejected", has(post("rules/add","{\"ip\":\"1.2.3.4\",\"action\":\"DROP\"}"),"400","ALLOW or BLOCK"),"");
        check("watch: invalid domain rejected", has(post("watch/add","{\"domain\":\"not a domain\"}"),"400","valid domain"),"");

        System.out.println("== Firewall + watchlist CRUD");
        check("firewall: add BLOCK 192.0.2.100 (desc optional)", has(post("rules/add","{\"ip\":\"192.0.2.100\",\"action\":\"block\"}"),"200","ok"),"");
        check("firewall: add IPv6 normalised", has(post("rules/add","{\"ip\":\"fe80::1\",\"action\":\"ALLOW\",\"desc\":\"v6\"}"),"200","ok"),"");
        st=get("state");
        check("state lists both rules, IPv6 expanded form", st[1].contains("\"ip\":\"192.0.2.100\"")&&st[1].contains("\"ip\":\"fe80:0:0:0:0:0:0:1\""), st[1].replaceAll(".*\"rules\"","\"rules\"").substring(0,Math.min(300,st[1].replaceAll(".*\"rules\"","\"rules\"").length())));
        check("watch: add valid domain", has(post("watch/add","{\"domain\":\"Evil.Example.\"}"),"200","ok"),"");
        check("watch list normalised to evil.example", get("state")[1].contains("\"evil.example\""),"");
        check("watch: remove", has(post("watch/remove","{\"domain\":\"evil.example\"}"),"200","ok")&&!get("state")[1].contains("\"evil.example\""),"");
        check("rules/enable toggles", has(post("rules/enable","{\"id\":2,\"enabled\":false}"),"200","ok")&&get("state")[1].contains("\"enabled\":false"),"");
        check("rules/remove deletes", has(post("rules/remove","{\"id\":2}"),"200","ok")&&!get("state")[1].contains("fe80"),"");

        System.out.println("== Settings persistence");
        String cfg="{\"save\":true,\"ids\":true,\"dns\":true,\"devices\":true,\"firewall\":true,\"logs\":false,\"refresh\":1000}";
        check("settings saved", has(post("settings",cfg),"200","ok"),"");
        st=get("state");
        check("settings reflected in /state config", st[1].contains("\"refresh\":1000")&&st[1].contains("\"logs\":false"), st[1]);

        System.out.println("== Port scanner");
        String[] sc=post("scan","{}");
        check("scan common ports returns 14 rows", sc[0].equals("200")&&sc[1].split("\\],\\[").length==14, sc[0]+" "+sc[1]);
        sc=post("scan","{\"port\":8080}");
        check("scan 8080 (the API itself) is OPEN", has(sc,"200","\"OPEN\""), sc[1]);
        sc=post("scan","{\"port\":1}");
        check("scan closed port -> CLOSED", has(sc,"200","CLOSED"), sc[1]);

        System.out.println("== Capture error path");
        String[] br=post("start","{\"id\":\"broken0\"}");
        sleep(600);
        st=get("state");
        check("broken adapter: start OK, error surfaced in state", br[0].equals("200")&&st[1].contains("\"captureError\":\"broken0: Npcap is not installed"), st[1].substring(0,Math.min(250,st[1].length())));
        check("broken adapter: capture ends (running=false, busy=false)", st[1].contains("\"running\":false,\"busy\":false"), st[1].substring(0,120));

        System.out.println("== ALL interfaces mode");
        org.pcap4j.core.Pcaps.OPENED.clear();
        if(a.length>0 && a[0].equals("allfail")){
            post("start","{\"id\":\"ALL\"}"); sleep(800);
            st=get("state");
            check("ALL: every adapter failing -> captureError reported, capture ends", st[1].contains("\"captureError\":\"")&&st[1].contains("Npcap is not installed")&&st[1].contains("\"running\":false"), st[1].substring(0,Math.min(300,st[1].length())));
            System.out.println("\nRESULT: "+pass+" passed, "+fail+" failed"); System.exit(fail==0?0:1);
        }
        check("start ALL", has(post("start","{\"id\":\"ALL\"}"),"200","ok"),"");
        sleep(2500);
        st=get("state");
        int totalAll=num(st[1],"\"total\":");
        check("ALL: both working adapters feed one combined view (>=48 packets in 2.5s)", totalAll>=48, "total="+totalAll);
        check("ALL: opened fake0, fake1 and attempted broken0", org.pcap4j.core.Pcaps.OPENED.containsAll(List.of("fake0","fake1","broken0")), org.pcap4j.core.Pcaps.OPENED.toString());
        check("ALL: loopback adapter skipped", !org.pcap4j.core.Pcaps.OPENED.contains("lo0"), org.pcap4j.core.Pcaps.OPENED.toString());
        check("ALL: one broken adapter does not raise an error", st[1].contains("\"captureError\":\"\""), st[1].substring(0,Math.min(200,st[1].length())));
        check("ALL: running=true", st[1].contains("\"running\":true"), "");
        check("ALL: raw 802.11 adapter (DLT 105) is skipped, not shown as OTHER rows", org.pcap4j.core.Pcaps.OPENED.contains("wifi105")&&!st[1].contains("Raw 802.11 adapter -")&&!st[1].contains("\"OTHER\""), st[1].substring(0,Math.min(400,st[1].length())));
        check("ALL: adapter diagnostics list Ethernet adapters with decoded counts", st[1].contains("Fake test adapter - Ethernet (DLT 1): ")&&st[1].contains("Second fake adapter - Ethernet (DLT 1): ")&&st[1].contains("with readable IP/ARP"), st[1].substring(0,Math.min(400,st[1].length())));
        long sa=System.currentTimeMillis();
        check("ALL: stop OK", has(post("stop","{}"),"200","ok"),"");
        check("ALL: stop prompt (<1500 ms)", System.currentTimeMillis()-sa<1500, (System.currentTimeMillis()-sa)+" ms");
        sleep(300);
        check("ALL: running=false after stop", get("state")[1].contains("\"running\":false"),"");

        System.out.println("== Live capture (DB unavailable on purpose)");
        long t0=System.currentTimeMillis();
        check("start fake0", has(post("start","{\"id\":\"fake0\"}"),"200","ok"),"");
        sleep(2500);
        long q0=System.currentTimeMillis(); st=get("state"); long lat=System.currentTimeMillis()-q0;
        String body=st[1];
        int total=num(body,"\"total\":");
        check("state latency < 250 ms while DB is down (was blocked)", lat<250, lat+" ms");
        check("capture not throttled: >=26 packets in 2.5s (orig code ~5)", total>=26, "total="+total);
        if(strictPerf){ System.out.println("\nRESULT: "+pass+" passed, "+fail+" failed"); System.exit(fail==0?0:1); }
        check("running=true", body.contains("\"running\":true"), "");
        check("RAW DECODE: TCP row has real src/dst IP, ports, size and SYN flag", body.contains("\"192.168.1.10\",\"93.184.216.34\",\"TCP\",50000,443,54,\"SYN\""), body.substring(0,Math.min(600,body.length())));
        check("RAW DECODE: UDP row has real IPs and ports", body.contains("\"192.168.1.20\",\"192.168.1.1\",\"UDP\",6000,4444"), "");
        check("RAW DECODE: DNS question parsed from bytes (example.com, type A)", body.contains("\"example.com\",\"A\""), "");
        check("RAW DECODE: no OTHER rows and no '-' source IPs from IP traffic", !body.contains("\"OTHER\"")&&!body.contains(",\"-\",\"-\",\"TCP\""), "");
        check("TCP/UDP/ARP protocol counts", body.contains("\"TCP\":")&&body.contains("\"UDP\":")&&body.contains("\"ARP\":"), body);
        check("PORT_SCAN alert raised", body.contains("PORT_SCAN"), "");
        check("UNUSUAL_PORT alert raised", body.contains("UNUSUAL_PORT"), "");
        check("DNS_WATCHLIST alert raised (blocked.example)", body.contains("DNS_WATCHLIST"), "");
        check("BLOCKLIST_MATCH alert raised (192.0.2.100 rule)", body.contains("BLOCKLIST_MATCH"), "");
        check("blocked evaluations counted", num(body,"\"blocked\":")>0, "");
        check("dnsTotal >= 2 (counters accumulate per session), domains map has example.com", num(body,"\"dnsTotal\":")>=2&&body.contains("\"example.com\":"), "");
        check("device discovered via ARP 192.168.1.1", body.contains("\"192.168.1.1\",\"de:ad:be:ef:00:01\""), "");
        check("alertStorageError surfaced (DB down)", body.contains("\"alertStorageError\":\"")&&!body.contains("\"alertStorageError\":\"\""), "");
        check("storageError surfaced (DB down)", !body.contains("\"storageError\":\"\""), "");
        check("traffic buckets present", body.contains("\"traffic\":{\"")||body.contains("\"traffic\":{"), "");
        check("second start while running -> 400", has(post("start","{\"id\":\"fake0\"}"),"400","already active"), "");
        long s0=System.currentTimeMillis();
        check("stop OK", has(post("stop","{}"),"200","ok"), "");
        long stopMs=System.currentTimeMillis()-s0;
        check("stop returns promptly (<1500 ms)", stopMs<1500, stopMs+" ms");
        sleep(200);
        check("running=false after stop", get("state")[1].contains("\"running\":false"), "");
        check("restart after stop works", has(post("start","{\"id\":\"fake0\"}"),"200","ok"),"");
        sleep(300);
        post("stop","{}");

        System.out.println("== Reports (DB unavailable) degrade to JSON errors, not crashes");
        for(String ep:new String[]{"reports","history/alerts","export/packets","export/alerts","export/summary"}){
            String[] r=get(ep);
            check("GET /"+ep+" -> 500 JSON error", r[0].equals("500")&&r[1].startsWith("{\"error\":"), r[0]+" "+r[1]);
        }
        System.out.println("\nRESULT: "+pass+" passed, "+fail+" failed");
        System.exit(fail==0?0:1);
    }
    static int num(String body,String key){ int i=body.indexOf(key); if(i<0) return -1; i+=key.length(); int j=i; while(j<body.length()&&Character.isDigit(body.charAt(j))) j++; return Integer.parseInt(body.substring(i,j)); }
}
