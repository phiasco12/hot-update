package com.company.hotupdate;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.json.JSONObject;

/** Optional release extension. Only the existing signed installer can call this. */
final class HUAdvanced {
    static final String INVENTORY = "hotupdate-native-inventory.json";
    static final String CONFIG = "hotupdate-plugin-config.json";
    static final int INVENTORY_MAX = 1024 * 1024, CONFIG_MAX = 64 * 1024;
    interface AssetReader { InputStream open(String path) throws Exception; }
    interface PatchFetcher { byte[] fetch(String hash, int size) throws Exception; }
    private static void require(boolean condition,String message)throws Exception { if(!condition)throw new Exception(message); }
    private static int number(JSONObject o,String field,int min,int max)throws Exception {
        Object value=o.get(field);
        require(value instanceof Integer || value instanceof Long,"Invalid advanced integer: "+field);
        long n=((Number)value).longValue();require(n>=min&&n<=max,"Advanced integer out of range: "+field);return (int)n;
    }
    private static String sha(JSONObject o,String field)throws Exception {
        String value=o.getString(field);require(value.matches("[0-9a-f]{64}"),"Invalid advanced hash");return value;
    }
    static boolean wrapperPath(String path) {
        if(path==null||path.length()>240||!path.matches("plugins/[A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_./-]+\\.js"))return false;
        for(String part:path.split("/",-1))if(part.isEmpty()||part.equals(".")||part.equals(".."))return false;
        String pkg=path.split("/")[1].toLowerCase(Locale.ROOT);
        return !pkg.equals("cordova-plugin-company-hot-update")&&!pkg.equals("hot-update")&&!pkg.equals("hot-update-capacitor");
    }
    static boolean reserved(String path) {return INVENTORY.equalsIgnoreCase(path)||CONFIG.equalsIgnoreCase(path);}
    static String inventoryPath(String framework) {return "cordova".equals(framework)?"cordova_plugins.js":INVENTORY;}
    static byte[] asset(AssetReader reader,String path,int limit)throws Exception {
        try(InputStream in=reader.open(path)){return HUBytePatch.read(in,limit,null);}
    }
    static byte[] file(File f,int limit)throws Exception {
        if(!f.isFile()||f.length()<1||f.length()>limit||!f.getCanonicalFile().equals(new File(f.getParentFile().getCanonicalFile(),f.getName())))return null;
        try(InputStream in=new FileInputStream(f)){return HUBytePatch.read(in,limit,null);}
    }
    private static boolean protectedPath(String path) {
        String p=path.toLowerCase(Locale.ROOT);
        return p.equals("cordova.js")||p.equals("cordova_plugins.js")||p.equals("capacitor.js")||p.equals("capacitor.config.json")||p.equals("capacitor.plugins.json")||p.startsWith("__hotupdate__/")||p.equals(INVENTORY);
    }
    // This must run for both a network installation and a cold-start cache load.
    static boolean validateEntry(JSONObject e,boolean ordinaryAllowed,String framework,AssetReader assets)throws Exception {
        String path=e.getString("path");
        if(!e.has("compat"))return ordinaryAllowed&&!reserved(path);
        JSONObject c=e.getJSONObject("compat");
        require(number(c,"format",1,1)==1&&framework.equals(c.getString("framework")),"Plugin update targets a different native framework");
        String mode=c.getString("mode");
        if("plugin".equals(mode)){
            require((ordinaryAllowed||wrapperPath(path))&&!protectedPath(path)&&!reserved(path)&&path.toLowerCase(Locale.ROOT).endsWith(".js"),"Protected or invalid plugin JavaScript path");
            if(path.toLowerCase(Locale.ROOT).startsWith("plugins/"))require(wrapperPath(path),"Protected plugin wrapper");
            number(e,"size",1,HUBytePatch.MAX);
            int baseSize=number(c,"original_size",1,HUBytePatch.MAX);
            require(HUBytePatch.matches(asset(assets,path,baseSize),baseSize,sha(c,"original_sha256")),"Plugin compatibility: original bundled JavaScript does not match");
        }else if("config".equals(mode)){
            require(CONFIG.equals(path)&&!e.has("delta"),"Invalid remote configuration path");number(e,"size",1,CONFIG_MAX);
        }else throw new Exception("Unknown compatibility mode");
        JSONObject required=c.getJSONObject("required");
        require(required.length()<=256&&(!"plugin".equals(mode)||required.length()>0),"Invalid plugin requirements");
        if(wrapperPath(path))require(required.has(path.split("/")[1]),"Owning plugin requirement missing");
        int invSize=number(c,"inventory_size",1,INVENTORY_MAX);
        require(HUBytePatch.matches(asset(assets,inventoryPath(framework),invSize),invSize,sha(c,"inventory_sha256")),"Plugin compatibility: installed build inventory does not match");
        return true;
    }
    // A patch is an optimization only. Any mismatch returns null so the caller
    // uses the original full-file download and atomic commit implementation.
    static byte[] tryDelta(JSONObject e,File cache,AssetReader assets,PatchFetcher fetcher) {
        if(!e.has("delta"))return null;
        try {
            JSONObject d=e.getJSONObject("delta");number(d,"format",1,1);
            int baseSize=number(d,"base_size",1,HUBytePatch.MAX),patchSize=number(d,"patch_size",1,HUBytePatch.MAX),outputSize=number(e,"size",1,HUBytePatch.MAX);
            int prefix=number(d,"prefix",0,baseSize),suffix=number(d,"suffix",0,baseSize);
            require((long)prefix+suffix<=baseSize&&(long)prefix+suffix+patchSize==outputSize&&patchSize<outputSize,"Invalid partial update bounds");
            String baseHash=sha(d,"base_sha256"),patchHash=sha(d,"patch_sha256"),outputHash=sha(e,"sha256");
            byte[] base=null;
            try{base=file(new File(cache,baseHash),baseSize);}catch(Exception ignored){}
            if(!HUBytePatch.matches(base,baseSize,baseHash)){
                base=asset(assets,e.getString("path"),baseSize);
                if(!HUBytePatch.matches(base,baseSize,baseHash))return null;
            }
            byte[] patch=fetcher.fetch(patchHash,patchSize);
            return HUBytePatch.apply(base,patch,baseSize,baseHash,patchSize,patchHash,prefix,suffix,outputSize,outputHash);
        }catch(Exception ignored){return null;}
    }
    static JSONObject parseConfig(byte[] data)throws Exception {
        if(data==null)return new JSONObject().put("schema",1).put("plugins",new JSONObject());
        require(data.length>0&&data.length<=CONFIG_MAX,"Invalid remote configuration size");
        JSONObject config=new JSONObject(new String(data,StandardCharsets.UTF_8));
        number(config,"schema",1,1);require(config.getJSONObject("plugins").length()<=256,"Invalid remote configuration");return config;
    }
    static JSONObject parseInventory(byte[] data)throws Exception {
        JSONObject inventory=new JSONObject(new String(data,StandardCharsets.UTF_8));number(inventory,"schema",1,1);
        require("capacitor".equals(inventory.getString("framework"))&&inventory.getJSONObject("plugins").length()<=256,"Invalid Capacitor build inventory");return inventory;
    }
}
