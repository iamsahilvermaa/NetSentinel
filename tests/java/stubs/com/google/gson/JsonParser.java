package com.google.gson;
import java.util.*;
public class JsonParser {
    private final String s; private int i;
    private JsonParser(String s){this.s=s;}
    public static JsonElement parseString(String s){
        JsonParser p=new JsonParser(s); p.ws(); Object v=p.val(); p.ws();
        if(p.i!=s.length()) throw new JsonParseException("Trailing data");
        return new JsonElement(v);
    }
    private void ws(){ while(i<s.length()&&Character.isWhitespace(s.charAt(i))) i++; }
    private Object val(){
        if(i>=s.length()) throw new JsonParseException("Unexpected end");
        char c=s.charAt(i);
        if(c=='{'){ i++; Map<String,Object> m=new LinkedHashMap<>(); ws(); if(s.charAt(i)=='}'){i++;return m;}
            while(true){ ws(); String k=str(); ws(); if(s.charAt(i++)!=':') throw new JsonParseException("Expected :"); ws(); m.put(k,val()); ws();
                char d=s.charAt(i++); if(d=='}')return m; if(d!=',') throw new JsonParseException("Expected , or }"); } }
        if(c=='['){ i++; List<Object> l=new ArrayList<>(); ws(); if(s.charAt(i)==']'){i++;return l;}
            while(true){ ws(); l.add(val()); ws(); char d=s.charAt(i++); if(d==']')return l; if(d!=',') throw new JsonParseException("Expected , or ]"); } }
        if(c=='"') return str();
        if(s.startsWith("true",i)){i+=4;return true;} if(s.startsWith("false",i)){i+=5;return false;} if(s.startsWith("null",i)){i+=4;return null;}
        int st=i; while(i<s.length()&&"+-0123456789.eE".indexOf(s.charAt(i))>=0) i++;
        if(st==i) throw new JsonParseException("Unexpected character "+c);
        String n=s.substring(st,i); try{ return n.contains(".")||n.contains("e")||n.contains("E")? (Object)Double.parseDouble(n) : (Object)Long.parseLong(n);}catch(NumberFormatException e){throw new JsonParseException(n);}
    }
    private String str(){
        if(s.charAt(i)!='"') throw new JsonParseException("Expected string"); i++; StringBuilder b=new StringBuilder();
        while(true){ char c=s.charAt(i++); if(c=='"')break; if(c=='\\'){ char e=s.charAt(i++); switch(e){case 'n':b.append('\n');break;case 't':b.append('\t');break;case 'u':b.append((char)Integer.parseInt(s.substring(i,i+4),16));i+=4;break;default:b.append(e);} } else b.append(c); }
        return b.toString();
    }
}
