package com.google.gson;
public class JsonElement {
    final Object v;
    JsonElement(Object v){this.v=v;}
    public boolean isJsonNull(){return v==null;}
    public String getAsString(){ if(v instanceof java.util.Map||v instanceof java.util.List) throw new UnsupportedOperationException(); return String.valueOf(v);}
    public int getAsInt(){ if(v instanceof Number n) return n.intValue(); return Integer.parseInt(String.valueOf(v)); }
    public boolean getAsBoolean(){ if(v instanceof Boolean b) return b; return Boolean.parseBoolean(String.valueOf(v)); }
    @SuppressWarnings("unchecked") public JsonObject getAsJsonObject(){ if(!(v instanceof java.util.Map)) throw new IllegalStateException("Not a JSON Object: "+v); return new JsonObject((java.util.Map<String,Object>)v);}
}
