package com.google.gson;
import java.util.*;
public class Gson {
    public String toJson(Object o){ StringBuilder b=new StringBuilder(); w(b,o); return b.toString(); }
    private void w(StringBuilder b,Object o){
        if(o==null){b.append("null");}
        else if(o instanceof Number||o instanceof Boolean){b.append(o);}
        else if(o instanceof CharSequence){q(b,o.toString());}
        else if(o instanceof Map<?,?> m){b.append('{');boolean f=true;for(var e:m.entrySet()){if(!f)b.append(',');f=false;q(b,String.valueOf(e.getKey()));b.append(':');w(b,e.getValue());}b.append('}');}
        else if(o instanceof Iterable<?> it){b.append('[');boolean f=true;for(var e:it){if(!f)b.append(',');f=false;w(b,e);}b.append(']');}
        else q(b,o.toString());
    }
    private void q(StringBuilder b,String s){ b.append('"'); for(char c:s.toCharArray()){ switch(c){case '"':b.append("\\\"");break;case '\\':b.append("\\\\");break;case '\n':b.append("\\n");break;case '\r':b.append("\\r");break;case '\t':b.append("\\t");break;default:if(c<0x20)b.append(String.format("\\u%04x",(int)c));else b.append(c);} } b.append('"'); }
}
