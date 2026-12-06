package com.google.gson;
import java.util.Map;
public class JsonObject extends JsonElement {
    private final Map<String,Object> m;
    JsonObject(Map<String,Object> m){super(m);this.m=m;}
    public JsonElement get(String k){ return m.containsKey(k)? new JsonElement(m.get(k)) : null; }
    public boolean has(String k){ return m.containsKey(k); }
}
