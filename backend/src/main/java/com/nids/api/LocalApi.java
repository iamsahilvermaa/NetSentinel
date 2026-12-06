package com.nids.api;

import com.google.gson.*;
import com.nids.model.*;
import com.nids.service.*;
import com.nids.repository.*;
import com.sun.net.httpserver.*;
import org.pcap4j.core.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Executors;

public class LocalApi {
    private final PacketCaptureService capture = new PacketCaptureService();
    private final Gson gson = new Gson();
    private final ReportService reports = new ReportService();
    private static List<Object> row(Object... values) { return Arrays.asList(values); }
    private static Map<String,Object> obj(Object... pairs) {
        Map<String,Object> result = new LinkedHashMap<>();
        for (int i=0;i<pairs.length;i+=2) result.put((String)pairs[i],pairs[i+1]);
        return result;
    }
    private static JsonElement field(JsonObject p,String key) {
        JsonElement e=p.get(key);
        if(e==null||e.isJsonNull())throw new IllegalArgumentException("Missing field: "+key);
        return e;
    }
    private static String str(JsonObject p,String key) {return field(p,key).getAsString();}
    private static int integer(JsonObject p,String key) {
        try {return field(p,key).getAsInt();}
        catch(NumberFormatException e){throw new IllegalArgumentException("Field must be a number: "+key);}
    }
    private static boolean bool(JsonObject p,String key) {return field(p,key).getAsBoolean();}
    private static String optional(JsonObject p,String key) {
        JsonElement e=p.get(key);
        return e==null||e.isJsonNull()?"":e.getAsString();
    }
    private static <T> List<T> tail(List<T> list,int max) {
        return list.size()<=max?list:new ArrayList<>(list.subList(list.size()-max,list.size()));
    }
    public void start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1",8080),0);
        server.createContext("/api/",this::handle);
        server.setExecutor(Executors.newFixedThreadPool(4));
        Runtime.getRuntime().addShutdownHook(new Thread(()->{server.stop(0);capture.stopCapture();}));
        server.start();
        System.out.println("NetSentinel API: http://127.0.0.1:8080/api/state");
    }
    private void handle(HttpExchange x) throws IOException {
        try {
            String origin=x.getRequestHeaders().getFirst("Origin");
            if(origin!=null && !Set.of("http://localhost:5173","http://127.0.0.1:5173","http://localhost:8080","http://127.0.0.1:8080").contains(origin)) { send(x,403,obj("error","Local origin required"));return; }
            String host=x.getRequestHeaders().getFirst("Host");
            if(!Set.of("localhost:8080","127.0.0.1:8080","localhost:5173","127.0.0.1:5173").contains(host)) {send(x,403,obj("error","Local host required"));return;}
            String path=x.getRequestURI().getPath().substring(5);
            if(x.getRequestMethod().equals("GET")) {
                switch(path) {
                    case "state" -> send(x,200,state());
                    case "interfaces" -> send(x,200,interfaces());
                    case "reports" -> send(x,200,report());
                    case "history/alerts" -> send(x,200,new AlertRepository().getRecentAlerts().stream().map(this::alertRow).toList());
                    case "export/packets", "export/alerts", "export/summary" -> export(x,path.substring(7));
                    default -> send(x,404,obj("error","Unknown endpoint"));
                }
            } else if(x.getRequestMethod().equals("POST")) {
                String ct=x.getRequestHeaders().getFirst("Content-Type");
                if(ct==null||!ct.startsWith("application/json")){send(x,415,obj("error","JSON required"));return;}
                byte[] raw=x.getRequestBody().readNBytes(65537);
                if(raw.length>65536)throw new IllegalArgumentException("Request too large");
                JsonObject p=JsonParser.parseString(new String(raw,StandardCharsets.UTF_8)).getAsJsonObject();
                Object result=action(path,p);send(x,200,result);
            } else send(x,405,obj("error","Method not allowed"));
        } catch (IllegalArgumentException | IllegalStateException | ClassCastException | UnsupportedOperationException | JsonParseException e) {send(x,400,obj("error",e.getMessage()==null?"Invalid request":e.getMessage()));}
        catch (Exception | LinkageError e) {send(x,500,obj("error",e.toString()));}
        finally {x.close();}
    }
    private void send(HttpExchange x,int status,Object body) throws IOException {
        byte[] bytes=gson.toJson(body).getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
        x.getResponseHeaders().set("Cache-Control","no-store");
        x.sendResponseHeaders(status,bytes.length);x.getResponseBody().write(bytes);
    }
    /** Every usable interface: skips loopback and adapters that are down; falls back gracefully. */
    private List<PcapNetworkInterface> activeInterfaces() throws Exception {
        List<PcapNetworkInterface> all=Pcaps.findAllDevs();
        List<PcapNetworkInterface> active=all.stream().filter(d->!d.isLoopBack()&&d.isUp()&&d.isRunning()).toList();
        if(!active.isEmpty())return active;
        return all.stream().filter(d->!d.isLoopBack()).toList();
    }
    private Object interfaces() throws Exception {
        List<Map<String,Object>> result=new ArrayList<>();
        for(var d: Pcaps.findAllDevs()) result.add(obj("id",d.getName(),"label",d.getDescription()==null?d.getName():d.getDescription()));
        return result;
    }
    private List<Object> packetRow(PacketInfo p){return row(p.getTimestamp(),p.getSourceIP(),p.getDestinationIP(),p.getProtocol(),p.getSourcePort(),p.getDestinationPort(),p.getPacketSize(),p.getTcpFlags());}
    private List<Object> alertRow(SecurityAlert a){return row(a.getTimestamp(),a.getAlertType(),a.getSeverity(),a.getSourceIP(),a.getDestinationIP(),a.getMessage());}
    private Object state(){
        boolean busy=capture.isBusy();
        synchronized(capture.getDataLock()) {
            var t=capture.getTrafficAnalyzer();var a=capture.getAlertService();var d=capture.getDnsMonitor();var fw=capture.getFirewallService();var s=capture.getSettingsService().getSettings();
            List<List<Object>> alerts=new ArrayList<>(a.getAlerts().stream().map(this::alertRow).toList());Collections.reverse(alerts);
            List<List<Object>> dns=new ArrayList<>(tail(d.getRecords(),1000).stream().map(v->row(v.getTimestamp(),v.getSourceIP(),v.getDnsServer(),v.getDomain(),v.getQueryType())).toList());Collections.reverse(dns);
            return obj("running",capture.isRunning(),"busy",busy,"captureError",capture.getCaptureError(),"storageError",capture.getStorageError(),"adapters",capture.getAdapterDiagnostics(),"alertStorageError",a.getStorageError(),"total",t.getTotalPackets(),"bytes",t.getTotalBytes(),"alertTotal",a.getTotalAlerts(),"packets",capture.getRecentPackets().stream().map(this::packetRow).toList(),"alerts",alerts,"protocols",t.getProtocolCount(),"traffic",capture.getTrafficBuckets(),"ips",capture.getIpAnalyzer().getMostActiveIPs().stream().limit(500).map(v->row(v.getIpAddress(),v.getSentPackets(),v.getReceivedPackets(),v.getSentBytes(),v.getReceivedBytes(),v.getProtocols().toString(),v.getFirstSeen(),v.getLastSeen())).toList(),"dns",dns,"dnsTotal",d.getTotalQueries(),"domains",d.getDomainCount(),"watch",d.getWatchlist(),"devices",capture.getDeviceDiscovery().getDevices().stream().map(v->row(v.getIpAddress(),v.getMacAddress(),v.getStatus(),v.getPacketCount(),v.getFirstSeen(),v.getLastSeen())).toList(),"rules",fw.getRules().stream().map(v->obj("id",v.getId(),"ip",v.getIpAddress(),"action",v.getAction(),"desc",v.getDescription(),"enabled",v.isEnabled())).toList(),"allowed",fw.getAllowedPackets(),"blocked",fw.getBlockedPackets(),"config",obj("save",s.isSavePackets(),"ids",s.isIntrusionDetection(),"dns",s.isDnsMonitoring(),"devices",s.isDeviceDiscovery(),"firewall",s.isFirewallEnabled(),"logs",s.isConsoleLogging(),"refresh",s.getRefreshInterval()));
        }
    }
    private Object action(String path,JsonObject p) throws Exception {
        switch(path) {
            case "start" -> { synchronized(capture) { if(capture.isBusy())throw new IllegalArgumentException("Capture already active or stopping");String id=str(p,"id");if(id.equals("ALL")){var devices=activeInterfaces();if(devices.isEmpty())throw new IllegalArgumentException("No network interfaces found");capture.startCapture(devices);}else{var device=Pcaps.getDevByName(id);if(device==null)throw new IllegalArgumentException("Interface not found");capture.startCapture(device);} } }
            case "stop" -> capture.stopCapture();
            case "scan" -> {var scanner=new PortScannerService();var results=p.has("port")?List.of(scanner.scanPort(integer(p,"port"))):scanner.scanCommonPorts();return results.stream().map(v->row(v.getPort(),v.getStatus(),v.getService(),v.getResponseTime()+" ms")).toList();}
            case "settings" -> {var s=new AppSettings();s.setSavePackets(bool(p,"save"));s.setIntrusionDetection(bool(p,"ids"));s.setDnsMonitoring(bool(p,"dns"));s.setDeviceDiscovery(bool(p,"devices"));s.setFirewallEnabled(bool(p,"firewall"));s.setConsoleLogging(bool(p,"logs"));s.setRefreshInterval(integer(p,"refresh"));capture.getSettingsService().saveSettings(s);}
            default -> {synchronized(capture.getDataLock()) {switch(path) {
                case "watch/add" -> capture.getDnsMonitor().addWatchlistDomain(str(p,"domain"));
                case "watch/remove" -> capture.getDnsMonitor().removeWatchlistDomain(str(p,"domain"));
                case "rules/add" -> capture.getFirewallService().addRule(str(p,"ip"),str(p,"action"),optional(p,"desc"));
                case "rules/remove" -> capture.getFirewallService().removeRule(integer(p,"id"));
                case "rules/enable" -> capture.getFirewallService().setRuleEnabled(integer(p,"id"),bool(p,"enabled"));
                default -> throw new IllegalArgumentException("Unknown action");
            }}}
        }
        return obj("ok",true);
    }
    private Object report() throws Exception {return obj("total",reports.getTotalPackets(),"alerts",reports.getTotalAlerts(),"bytes",reports.getTotalBytes(),"protocols",reports.getProtocolDistribution(),"severity",reports.getSeverityDistribution(),"types",reports.getAlertTypeDistribution());}
    private void export(HttpExchange x,String kind) throws Exception {
        Path tmp=Files.createTempFile("netsentinel-", ".tmp");
        try {
            switch(kind){case "packets" -> reports.exportPackets(tmp);case "alerts" -> reports.exportAlerts(tmp);case "summary" -> reports.exportSummary(tmp);default -> throw new IllegalArgumentException("Unknown export");}
            String ext=kind.equals("summary")?"txt":"csv";
            x.getResponseHeaders().set("Content-Type",ext.equals("txt")?"text/plain; charset=utf-8":"text/csv; charset=utf-8");
            x.getResponseHeaders().set("Content-Disposition","attachment; filename=netsentinel_"+kind+"."+ext);
            x.sendResponseHeaders(200,Files.size(tmp));Files.copy(tmp,x.getResponseBody());
        } finally {Files.deleteIfExists(tmp);}
    }
}
