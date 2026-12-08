package com.company.hotupdate;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;
import android.webkit.WebView;
import android.webkit.WebResourceResponse;
import org.apache.cordova.CordovaPluginPathHandler;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.Collections;
import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;
import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.concurrent.atomic.AtomicBoolean;

public final class HotUpdate extends CordovaPlugin {
    private static final String PLATFORM_ROOT_PUBLIC_KEY = "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAuWiGjooIe163OAxRupO1XJueH4R8BQV6a8+fge3YxSPQRCdHZlAIdA6ksd7M5KJvdcS2NxVaegYebZH8uskeFJ2pTHoSJl0csRjQhXns2+tTK/6MeAdlWIOR+1FZyQEw7EnWqmXkwG2gpYRFTcaBnDrpvIKHmhe7l2Ta+DIH2SA4zR9cUNrvlDBCc7QMoS03un8UWAzUwGh6IsEj/vAehINF9OlKIjvkn61vwQ9O1GReAAB/eHQNQXJVTEnS/+Bigo2oQsLnVuJQcXmZj10sX4gCxMTEsfzsVWkdkpvgQxrmYVQyW7Y/EaxPRbKx8EMoQKiWNA/Ybxf+VJ5DXJV7VgMm8ct3Gd7umxOOOl2JPbHXtEgSrp797R05l3Oflubil6Ism4g8S2F4AuK08NOhxSrgr2FSAmXTO7whPcF+WubcSZ9UYRKjLETae7yOhRf61SUr4aShpb0j+8eBIp5KzKWK0J2lFz9FORm6ThazNI3j64N7ngbGoJe1XjK3r6QZ5gPGLvkjD6rpo0AmxV9VkFmJO6YD6lMZWzNDFi1426OjY6jLlpFCbd78om+L0Qa/lWtFpiZmpEVmBv8U35lvlSGM2ctjh+rTFWEWDNs+DYLauY9Ps1/7PBTOhbBh7fNEfmc3jx7cCEaTwXcIiGdd1WQjueqCODZcjSYNrTa6gC0CAwEAAQ==";

    // The binding is a public identifier pinned by the native build, not a secret
    // supplied by downloaded JavaScript. A missing binding fails closed.
    private String nativeAppBinding;
    private synchronized String appBinding() throws Exception {
        if (nativeAppBinding != null) return nativeAppBinding;
        // Parse the APK's compiled config.xml independently of runtime options
        // and intent extras; updated web assets cannot replace this resource.
        org.apache.cordova.ConfigXmlParser parser = new org.apache.cordova.ConfigXmlParser();
        parser.parse(cordova.getActivity());
        String key=parser.getPreferences().getString("HotUpdateAppKey", "").trim();
        if (!key.matches("hu_[0-9a-f]{32}")) throw new Exception("HotUpdateAppKey is missing or invalid in native config.xml");
        nativeAppBinding=key;
        return key;
    }
    private String statePrefix(String version) throws Exception {
        return "binding:"+appBinding()+":v:"+version+":";
    }
    private static java.security.PublicKey rsaKey(String encoded) throws Exception {
        if (encoded.length()>8192) throw new Exception("Invalid certificate key length");
        java.security.PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode(encoded,Base64.NO_WRAP)));
        if (!(key instanceof java.security.interfaces.RSAPublicKey)) throw new Exception("Invalid RSA key");
        int bits=((java.security.interfaces.RSAPublicKey)key).getModulus().bitLength();
        if (bits<3072 || bits>8192) throw new Exception("Invalid RSA key size");
        return key;
    }
    private static void verifyBytes(byte[] bytes,byte[] sig,java.security.PublicKey key,String error) throws Exception {
        Signature verifier=Signature.getInstance("SHA256withRSA");
        verifier.initVerify(key);verifier.update(bytes);
        if (!verifier.verify(sig)) throw new Exception(error);
    }
    private static JSONObject signedCertificate(JSONObject object,java.security.PublicKey key) throws Exception {
        String encoded=object.getString("payload"), signature=object.getString("signature");
        if (encoded.length()>16384 || signature.length()>2048) throw new Exception("Certificate too large");
        byte[] bytes=Base64.decode(encoded,Base64.NO_WRAP);
        verifyBytes(bytes,Base64.decode(signature,Base64.NO_WRAP),key,"Invalid platform certificate signature");
        return new JSONObject(new String(bytes,StandardCharsets.UTF_8));
    }
    private void verifyCertifiedEnvelope(JSONObject outer,byte[] payload,byte[] signature) throws Exception {
        JSONObject identity=info();
        JSONObject issuer=signedCertificate(outer.getJSONObject("issuer"),rsaKey(PLATFORM_ROOT_PUBLIC_KEY));
        if (!"hu-issuer-v1".equals(issuer.getString("purpose")) || integer(issuer,"expires")<=System.currentTimeMillis()/1000L)
            throw new Exception("Invalid or expired platform issuer");
        JSONObject cert=signedCertificate(outer.getJSONObject("app_certificate"),rsaKey(issuer.getString("public_key")));
        if (!"hu-app-v1".equals(cert.getString("purpose")) || !appBinding().equals(cert.getString("app_key")))
            throw new Exception("Application certificate binding mismatch");
        for(String field:new String[]{"app","platform","version"}) {
            if(!identity.getString(field).equals(cert.getString(field))) throw new Exception("Wrong certificate target: "+field);
        }
        verifyBytes(payload,signature,rsaKey(cert.getString("public_key")),"Invalid signature");
    }

    private static final AtomicBoolean busy = new AtomicBoolean(false);
    private Context context() { return cordova.getActivity().getApplicationContext(); }
    // Random installation ID for monthly usage. Never use hardware or advertising IDs.
    // Keep it outside the version-scoped update cache and Android Auto Backup.
    private static String huInstallationId;
    private static synchronized String installationId(Context context) {
        if (huInstallationId != null) return huInstallationId;
        try {
            java.io.File dir = context.getNoBackupFilesDir();
            if (dir == null || !dir.isDirectory()) return null;
            android.util.AtomicFile file = new android.util.AtomicFile(new java.io.File(dir, "hotupdate-installation-v1"));
            try {
                String existing = new String(file.readFully(), java.nio.charset.StandardCharsets.US_ASCII);
                if (existing.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")) {
                    huInstallationId = existing; return existing;
                }
            } catch (java.io.FileNotFoundException missing) {
                // First launch. Other I/O failures are handled without blocking update checks.
            }
            String id = java.util.UUID.randomUUID().toString();
            java.io.FileOutputStream stream = null;
            try {
                stream = file.startWrite();
                stream.write(id.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                file.finishWrite(stream);
                stream = null;
                // A failed atomic write must not generate a new count on each launch.
                String stored = new String(file.readFully(), java.nio.charset.StandardCharsets.US_ASCII);
                if (!id.equals(stored)) return null;
                huInstallationId = id; return id;
            } catch (Exception failure) {
                if (stream != null) file.failWrite(stream);
                return null;
            }
        } catch (Exception ignored) { return null; }
    }
    private JSONObject info() throws Exception {
        Context c = context();
        return new JSONObject().put("app", c.getPackageName()).put("platform", "android")
            .put("version", c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName)
            .put("appKey", appBinding());
    }
    private void fail(CallbackContext cb, String message) {
        boolean wasInteractive=userUpdateInProgress;
        userUpdateInProgress=false;setProgress("failed",0,0,0);
        if(wasInteractive && nativeUpdateUI!=null) nativeUpdateUI.failure();
        busy.set(false);cb.error(message);
    }
    private static long integer(JSONObject p, String k) throws Exception {
        Object value = p.get(k);
        if (!(value instanceof Integer || value instanceof Long)) throw new Exception("Invalid integer: " + k);
        return ((Number)value).longValue();
    }
    @Override public boolean execute(String action, JSONArray args, CallbackContext cb) {
        if ("getProgress".equals(action)) { cb.success(progress); return true; }
        if ("getInfo".equals(action)) {
            try { JSONObject details=info(); String id=installationId(context()); if(id!=null)details.put("installationId",id); cb.success(details); } catch (Exception e) { cb.error("Cannot read application identity: "+e.getMessage()); }
            return true;
        }
        if ("getBuildInventory".equals(action) || "getRemotePluginConfig".equals(action)) {
            cordova.getThreadPool().execute(() -> {
                try { cb.success("getBuildInventory".equals(action) ? advancedInventory() : remotePluginConfig()); }
                catch (Exception e) { cb.error(e.getMessage() == null ? "Cannot read advanced configuration" : e.getMessage()); }
            });
            return true;
        }
        if (!"apply".equals(action) &&
            !"applyCached".equals(action)) return false;
        if (restartScheduled) { cb.error("Update is ready; app restart pending"); return true; }
        if (!busy.compareAndSet(false, true)) { cb.error("Update in progress"); return true; }
        userUpdateInProgress=false;plannedDownloadBytes=0;lastProgressAt=0;
        setProgress("preparing",0,0,0);
        final boolean fromCache = "applyCached".equals(action);
        final String requestedEnvelope = args.optString(0, "");
        final String requestedEndpoint = args.optString(1, "");
        cordova.getThreadPool().execute(() -> {
            try {
                JSONObject currentIdentity = info();

                SharedPreferences cacheState =
                    context().getSharedPreferences(
                        "company_hot_update",
                        Context.MODE_PRIVATE
                    );

                String cacheKey =
                    statePrefix(currentIdentity.getString("version")) + "envelope";

                final String envelope = fromCache
                    ? cacheState.getString(cacheKey, "")
                    : requestedEnvelope;

                if (fromCache && envelope.isEmpty()) {
                    JSONObject out = new JSONObject()
                        .put("status", "no-cached-update");

                    busy.set(false);
                    cb.success(out);
                    return;
                }

                if (envelope.length() > 16777216) throw new Exception("Envelope too large");
                JSONObject outer = new JSONObject(envelope);
                byte[] payload = Base64.decode(outer.getString("payload"), Base64.NO_WRAP);
                byte[] signature = Base64.decode(outer.getString("signature"), Base64.NO_WRAP);
                verifyCertifiedEnvelope(outer,payload,signature);
                JSONObject p = new JSONObject(new String(payload, StandardCharsets.UTF_8));
                JSONObject identity = info();
                for (String k : new String[]{"app", "platform", "version"}) {
                    if (!identity.getString(k).equals(p.getString(k))) throw new Exception("Wrong update target: " + k);
                }
                long format = integer(p, "format");

                if (format != 4)
                    throw new Exception("Unsupported format");
                long sequence = integer(p,"sequence"), expires = integer(p,"expires");
                if (sequence < 1 || sequence > 9007199254740991L || expires <= System.currentTimeMillis()/1000L) throw new Exception("Invalid or expired release");
                String source = format == 1 ? p.getString("source") : "";
                if (format == 1 && (source.isEmpty() || source.getBytes(StandardCharsets.UTF_8).length > 262144)) throw new Exception("Invalid source size");
                String digest = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(payload), Base64.NO_WRAP);
                SharedPreferences state = context().getSharedPreferences("company_hot_update", Context.MODE_PRIVATE);
                String prefix = statePrefix(identity.getString("version"));
                long highest = state.getLong(prefix+"seq", 0);
                if (sequence < highest || (sequence == highest && !digest.equals(state.getString(prefix+"digest", "")))) throw new Exception("Replay rejected");
                // Prevent legacy releases from replacing a cumulative snapshot.
                if (format != 4) {
                    String previous = state.getString(cacheKey, "");
                    if (!previous.isEmpty()) {
                        JSONObject old = new JSONObject(previous);
                        JSONObject oldPayload = new JSONObject(new String(Base64.decode(old.getString("payload"), Base64.NO_WRAP), StandardCharsets.UTF_8));
                        if (integer(oldPayload,"format") == 4 || (integer(oldPayload,"format") == 3 && format != 3)) throw new Exception("Use current release format");
                    }
                }
                                if (format == 4) {
                    if (envelope.length()>1048576) throw new Exception("Manifest too large");
                    loadLaunchFiles();
                    boolean changed=!digest.equals(state.getString(prefix+"digest",""));
                    long[] stats=new long[3];
                    if (!fromCache) {
                        plannedDownloadBytes=plannedDownload(p);
                        boolean repair=!changed && (plannedDownloadBytes>0 || (p.getJSONArray("files").length()>0 && launchExpiry==0));
                        if(changed || repair) {
                            if(declinedThisLaunch || nativeUpdateUI==null || !nativeUpdateUI.confirm(plannedDownloadBytes,repair)) {
                                declinedThisLaunch=true;onlineManifestApplied=true;
                                setProgress("deferred",0,0,0);
                                busy.set(false);cb.success(new JSONObject().put("status","deferred").put("sequence",sequence).put("restartRequired",false));return;
                            }
                            userUpdateInProgress=true;
                            if(destroyed || expires<=System.currentTimeMillis()/1000L)throw new Exception("Update no longer available");
                        }
                    }
                    setProgress("preparing",0,p.getJSONArray("files").length(),0);
                    java.util.Map<String,java.io.File> files=manifestFiles(p,requestedEndpoint,!fromCache,stats);
                    if (expires<=System.currentTimeMillis()/1000L) throw new Exception("Release expired during download");
                    if(destroyed)throw new Exception("Application was closed before update could be saved");
                    boolean envelopeChanged=!envelope.equals(state.getString(cacheKey,""));
                    if (!fromCache && envelopeChanged && !state.edit().putLong(prefix+"seq",sequence).putString(prefix+"digest",digest).putString(cacheKey,envelope).commit())
                        throw new Exception("Cannot commit manifest");
                    JSONObject out=new JSONObject().put("status","applied").put("mode","manifest-replacement")
                        .put("sequence",sequence).put("cached",fromCache).put("restartRequired",!fromCache && (changed || (files.size()>0 && launchExpiry==0)))
                        .put("fileCount",files.size()).put("downloadedFiles",stats[0]).put("downloadedBytes",stats[1]).put("reusedFiles",stats[2]);
                    setProgress("complete",files.size(),files.size(),stats[1]);
                    if (!fromCache) onlineManifestApplied = true;
                    boolean showSuccess=userUpdateInProgress;
                    userUpdateInProgress=false;
                    if(showSuccess) {
                        restartScheduled=true;
                        out.put("restartRequired",true).put("restartScheduled",true);
                    }
                    busy.set(false); cb.success(out);
                    if(showSuccess && nativeUpdateUI!=null) nativeUpdateUI.success(()->{});
                    return;
                }
                if (format == 2 || format == 3) {
                    java.util.Map<String, byte[]> files = releaseFiles(p);
                    loadLaunchFiles();
                    boolean changed = !envelope.equals(state.getString(cacheKey, ""));
                    if (!fromCache && changed) {
                        if (!state.edit().putLong(prefix+"seq", sequence)
                                .putString(prefix+"digest", digest).putString(cacheKey, envelope).commit())
                            throw new Exception("Cannot save replacement");
                    }
                    JSONObject out = new JSONObject().put("status","applied")
                        .put("mode",format == 3 ? "multi-file-replacement" : "file-replacement")
                        .put("sequence",sequence).put("cached",fromCache)
                        .put("restartRequired",!fromCache && changed);
                    if (format == 2) out.put("path",p.getString("path"));
                    else out.put("fileCount",files.size());
                    busy.set(false); cb.success(out); return;
                }
                // Save the accepted sequence before execution, including if the patch throws.
                if (!state.edit().putLong(prefix+"seq", sequence).putString(prefix+"digest", digest).commit()) throw new Exception("Cannot save release state");
                final String script = "(function(){try{(function(){\n"+source+"\n}).call(window);return 'HOT_UPDATE_OK';}catch(e){return 'HOT_UPDATE_ERROR:'+String(e);}})()";
                cordova.getActivity().runOnUiThread(() -> {
                    try {
                        if (!(webView.getView() instanceof WebView)) { fail(cb,"Unsupported WebView"); return; }
                        ((WebView)webView.getView()).evaluateJavascript(script, result -> {
                            if (!"\"HOT_UPDATE_OK\"".equals(result)) { fail(cb,"Hotfix execution failed: " + result); return; }
                            try {

                                cordova.getThreadPool().execute(() -> {

                                    try {

                                        if (!fromCache) {

                                            boolean saved = state.edit()
                                                .putString(cacheKey, envelope)
                                                .commit();

                                            if (!saved) {
                                                fail(cb, "Cannot save verified update");
                                                return;
                                            }

                                        }

                                        JSONObject out = new JSONObject()
                                            .put("status", "applied")
                                            .put("sequence", sequence)
                                            .put("cached", fromCache);

                                        busy.set(false);
                                        cb.success(out);

                                    } catch (Exception e) {

                                        fail(cb, "Cannot save or return update result");

                                    }

                                });

                            }
                            catch (Exception e) { fail(cb,"Cannot return result"); }
                        });
                    } catch (Exception e) { fail(cb,"Cannot execute hotfix"); }
                });
            } catch (Exception e) { fail(cb, "Update rejected: " + e.getMessage()); }
        });
        return true;
    }





    private NativeUpdateUI nativeUpdateUI;
    private volatile long plannedDownloadBytes;
    private volatile boolean userUpdateInProgress;
    private volatile boolean restartScheduled;
    private volatile boolean declinedThisLaunch;
    // Calculate only missing, unique, signed blobs; never estimate from a timer.
    private long plannedDownload(JSONObject p) throws Exception {
        JSONArray entries=p.getJSONArray("files");
        if(entries.length()>1000) throw new Exception("Too many files");
        java.io.File dir=blobDir();
        java.util.Set<String> paths=new java.util.HashSet<>();
        java.util.Map<String,Long> hashes=new java.util.HashMap<>();
        long releaseBytes=0, missingBytes=0;
        for(int i=0;i<entries.length();i++) {
            JSONObject entry=entries.getJSONObject(i);
            String path=entry.getString("path"),hash=entry.getString("sha256");
            long size=integer(entry,"size");
            if(!validSignedEntry(entry)||!paths.add(path)||!hash.matches("[0-9a-f]{64}")||size<1||size>BLOB_MAX||(releaseBytes+=size)>RELEASE_MAX)
                throw new Exception("Invalid manifest entry: "+path);
            try(InputStream original=context().getAssets().open("www/"+path)) { }
            Long prior=hashes.put(hash,size);
            if(prior!=null){if(prior.longValue()!=size)throw new Exception("Conflicting blob sizes");continue;}
            if(!validBlob(new java.io.File(dir,hash),size,hash)) missingBytes+=size;
        }
        return missingBytes;
    }
    @Override public void onPause(boolean multitasking) {
        if(nativeUpdateUI!=null)nativeUpdateUI.pause();
        super.onPause(multitasking);
    }
    @Override public void onResume(boolean multitasking) {
        super.onResume(multitasking);
        if(nativeUpdateUI!=null)nativeUpdateUI.resume();
    }

    private volatile JSONObject progress = new JSONObject();
    private long lastProgressAt;
    private void setProgress(String phase, long files, long total, long bytes) {
        try { progress = new JSONObject().put("phase",phase).put("processedFiles",files)
            .put("totalFiles",total).put("downloadedBytes",bytes).put("totalDownloadBytes",plannedDownloadBytes)
            .put("percent", "complete".equals(phase)?100:plannedDownloadBytes==0?0:Math.min(100,bytes*100/plannedDownloadBytes)); } catch (Exception ignored) { }
        if(userUpdateInProgress && nativeUpdateUI!=null)nativeUpdateUI.progress(bytes,plannedDownloadBytes,phase);
    }
    // Retain the current launch, committed manifest and every incoming hash.
    // Only evict unreferenced content when space is actually needed.
    private java.util.Set<String> protectedHashes(JSONObject incoming) throws Exception {
        java.util.Set<String> keep=new java.util.HashSet<>();
        for (java.io.File f:launchBlobs.values()) keep.add(f.getName());
        SharedPreferences state=context().getSharedPreferences("company_hot_update",Context.MODE_PRIVATE);
        String raw=state.getString(statePrefix(info().getString("version"))+"envelope", "");
        if (!raw.isEmpty()) {
            JSONObject old=new JSONObject(new String(Base64.decode(new JSONObject(raw).getString("payload"),Base64.NO_WRAP),StandardCharsets.UTF_8));
            if (integer(old,"format")==4) addHashes(keep,old);
        }
        addHashes(keep,incoming);
        return keep;
    }
    private void addHashes(java.util.Set<String> keep,JSONObject p) throws Exception {
        JSONArray entries=p.getJSONArray("files");
        if (entries.length()>1000) throw new Exception("Too many files");
        for(int i=0;i<entries.length();i++) {
            String h=entries.getJSONObject(i).getString("sha256");
            if(!h.matches("[0-9a-f]{64}")) throw new Exception("Invalid blob hash");
            keep.add(h);
        }
    }
    private void reserveBlobSpace(java.io.File dir,java.io.File target,long size,java.util.Set<String> keep) throws Exception {
        java.io.File[] existing=dir.listFiles();
        if(existing==null) throw new Exception("Cannot list cache");
        long used=0;
        java.util.List<java.io.File> candidates=new java.util.ArrayList<>();
        for(java.io.File f:existing) {
            if(f.getName().endsWith(".part")) { if(!f.delete()) throw new Exception("Cannot clean partial download"); continue; }
            used+=f.length();
            if(f.isFile() && f.getName().matches("[0-9a-f]{64}") && !keep.contains(f.getName())) candidates.add(f);
        }
        java.util.Collections.sort(candidates,(a,b)->Long.compare(a.lastModified(),b.lastModified()));
        // Temporary download must fit alongside the current file, even when repairing it.
        final long reserve=8L*1024*1024;
        for(java.io.File f:candidates) {
            if(used+size<=CACHE_MAX && dir.getUsableSpace()>=size+reserve) break;
            long len=f.length(); if(f.delete()) used-=len;
        }
        if(used+size>CACHE_MAX || dir.getUsableSpace()<size+reserve) throw new Exception("Insufficient update storage; active release retained");
    }

    private java.util.Map<String, java.io.File> launchBlobs = Collections.emptyMap();
    private static final long BLOB_MAX = 64L * 1024 * 1024;
    private static final long RELEASE_MAX = 256L * 1024 * 1024;
    private static final long CACHE_MAX = 512L * 1024 * 1024;
    private java.io.File blobDir() throws Exception {
        String version = info().getString("version");
        String id = hex(MessageDigest.getInstance("SHA-256").digest(version.getBytes(StandardCharsets.UTF_8)));
        java.io.File dir = new java.io.File(context().getFilesDir(), "hot-update-blobs/" + id);
        if (!dir.isDirectory() && !dir.mkdirs()) throw new Exception("Cannot create blob cache");
        return dir;
    }
    private static String hex(byte[] data) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] out = new char[data.length * 2];
        for (int i=0;i<data.length;i++) { out[i*2]=alphabet[(data[i]&255)>>>4]; out[i*2+1]=alphabet[data[i]&15]; }
        return new String(out);
    }
    private boolean validBlob(java.io.File file, long size, String hash) throws Exception {
        if (!file.isFile() || file.length()!=size) return false;
        MessageDigest d=MessageDigest.getInstance("SHA-256");
        try (InputStream in=new java.io.FileInputStream(file)) {
            byte[] buffer=new byte[65536]; int n;
            while ((n=in.read(buffer))!=-1) d.update(buffer,0,n);
        }
        return hash.equals(hex(d.digest()));
    }
    private void storeBlob(java.io.File dir, java.io.File target, InputStream in, long size, String hash, long deadline, java.util.Set<String> keep, boolean network, int index, int count, long completedBytes) throws Exception {
        reserveBlobSpace(dir,target,size,keep);
        java.io.File temp=java.io.File.createTempFile("blob-", ".part", dir);
        try {
            MessageDigest d=MessageDigest.getInstance("SHA-256"); long total=0;
            try (java.io.FileOutputStream out=new java.io.FileOutputStream(temp)) {
                byte[] buffer=new byte[65536]; int n;
                while ((n=in.read(buffer))!=-1) {
                    if (destroyed || android.os.SystemClock.elapsedRealtime()>deadline) throw new Exception("Download interrupted or deadline exceeded");
                    total+=n; if (total>size) throw new Exception("Blob exceeds signed size");
                    d.update(buffer,0,n); out.write(buffer,0,n);
                    if (network && android.os.SystemClock.elapsedRealtime()-lastProgressAt>=200) { lastProgressAt=android.os.SystemClock.elapsedRealtime(); setProgress("downloading",index,count,completedBytes+total); }
                }
                if (total!=size || !hash.equals(hex(d.digest()))) throw new Exception("Blob integrity check failed");
                out.getFD().sync();
            }
            if (!temp.renameTo(target)) throw new Exception("Cannot commit blob");
        } finally { if (temp.exists()) temp.delete(); }
    }
    private java.util.Map<String, java.io.File> manifestFiles(JSONObject p, String endpoint, boolean download, long[] stats) throws Exception {
        JSONArray entries=p.getJSONArray("files");
        if (entries.length()>1000) throw new Exception("Too many files");
        java.util.Map<String,java.io.File> result=new java.util.HashMap<>();
        java.io.File dir=blobDir(); long total=0;
        java.util.Set<String> keep=download ? protectedHashes(p) : Collections.emptySet();
        java.util.Set<String> paths=new java.util.HashSet<>(); long declared=0;
        for(int i=0;i<entries.length();i++) {
            JSONObject entry=entries.getJSONObject(i); String path=entry.getString("path"), hash=entry.getString("sha256"); long size=integer(entry,"size");
            if(!validSignedEntry(entry)||!paths.add(path)||!hash.matches("[0-9a-f]{64}")||size<1||size>BLOB_MAX||(declared+=size)>RELEASE_MAX) throw new Exception("Invalid manifest entry: "+path);
            try(InputStream original=context().getAssets().open("www/"+path)) { }
        }
        long deadline=android.os.SystemClock.elapsedRealtime()+300000L;
        for (int i=0;i<entries.length();i++) {
            if (android.os.SystemClock.elapsedRealtime()>deadline) throw new Exception("Manifest processing deadline exceeded");
            JSONObject entry=entries.getJSONObject(i);
            String path=entry.getString("path"), hash=entry.getString("sha256");
            long size=integer(entry,"size");
            if (!validSignedEntry(entry) || result.containsKey(path) || !hash.matches("[0-9a-f]{64}") || size<1 || size>BLOB_MAX || (total+=size)>RELEASE_MAX)
                throw new Exception("Invalid manifest entry: "+path);
            try (InputStream original=context().getAssets().open("www/"+path)) { }
            java.io.File target=new java.io.File(dir,hash);
            if (!validBlob(target,size,hash)) {
                if (!download) throw new Exception("Missing or corrupt cached blob: "+path);
                byte[] legacy=launchFiles.get(path);
                if (legacy!=null && legacy.length==size && hash.equals(hex(MessageDigest.getInstance("SHA-256").digest(legacy)))) {
                    try (InputStream in=new ByteArrayInputStream(legacy)) { storeBlob(dir,target,in,size,hash,deadline,keep,false,i,entries.length(),stats[1]); }
                    stats[2]++;
                } else {
                    byte[] reconstructed = HUAdvanced.tryDelta(entry,dir,this::openBundledAsset,(patchHash,patchSize)-> {
                        byte[] patch=fetchPartialPatch(endpoint,patchHash,patchSize,deadline);
                        stats[1]+=patch.length;return patch;
                    });
                    if(reconstructed!=null){
                        try(InputStream in=new ByteArrayInputStream(reconstructed)){storeBlob(dir,target,in,size,hash,deadline,keep,false,i,entries.length(),stats[1]);}
                        stats[0]++;
                    }else{
                    java.net.URI uri=new java.net.URI(endpoint);
                    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost()==null || uri.getRawUserInfo()!=null || uri.getRawFragment()!=null) throw new Exception("Invalid HTTPS endpoint");
                    String address=endpoint+(uri.getRawQuery()==null?"?":"&")+"blob="+hash;
                    javax.net.ssl.HttpsURLConnection conn=(javax.net.ssl.HttpsURLConnection)new java.net.URL(address).openConnection();
                    try {
                        conn.setInstanceFollowRedirects(false); conn.setConnectTimeout(15000); conn.setReadTimeout(15000);
                        conn.setRequestProperty("Accept-Encoding","identity"); conn.setUseCaches(false);
                        if (conn.getResponseCode()!=200) throw new Exception("Blob HTTP "+conn.getResponseCode());
                        try (InputStream in=conn.getInputStream()) { storeBlob(dir,target,in,size,hash,deadline,keep,true,i,entries.length(),stats[1]); }
                        stats[0]++; stats[1]+=size;
                    } finally { conn.disconnect(); }
                    }
                }
            } else stats[2]++;
            if (download) { target.setLastModified(System.currentTimeMillis()); setProgress("verifying",i+1,entries.length(),stats[1]); }
            result.put(path,target);
        }
        return result;
    }

    // Optional native recovery check: it can receive a manually published
    // signed release even when the application HTML/JS cannot start Cordova JS.
    // It never selects an old release or rolls back automatically.
    private volatile boolean onlineManifestApplied = false;
    private volatile boolean destroyed = false;
    private final android.os.Handler recoveryHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable recoveryTask = () -> {
        if (!destroyed && !onlineManifestApplied && !busy.get()) {
            cordova.getThreadPool().execute(() -> nativeRecoveryCheck());
        }
    };
    @Override protected void pluginInitialize() {
        super.pluginInitialize();
        nativeUpdateUI=new NativeUpdateUI(cordova.getActivity());
        if (!preferences.getString("HotUpdateRecoveryEndpoint", "https://rooz-dev.co.uk/hot_update_app/public/check.php").trim().isEmpty()) {
            recoveryHandler.postDelayed(recoveryTask, 25000L);
        }
    }
    @Override public void onDestroy() {
        destroyed = true;
        if(nativeUpdateUI!=null)nativeUpdateUI.destroy();
        recoveryHandler.removeCallbacks(recoveryTask);
        super.onDestroy();
    }
    private void nativeRecoveryCheck() {
        javax.net.ssl.HttpsURLConnection conn = null;
        try {
            if (destroyed || onlineManifestApplied || busy.get()) return;
            String configured = preferences.getString("HotUpdateRecoveryEndpoint", "https://rooz-dev.co.uk/hot_update_app/public/check.php").trim();
            java.net.URI uri = new java.net.URI(configured);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null ||
                uri.getRawUserInfo() != null || uri.getRawFragment() != null || uri.getRawQuery() != null)
                throw new Exception("Invalid recovery endpoint");
            JSONObject id = info();
            String endpoint = android.net.Uri.parse(configured).buildUpon()
                .appendQueryParameter("app", id.getString("app"))
                .appendQueryParameter("platform", "android")
                .appendQueryParameter("version", id.getString("version"))
                .appendQueryParameter("appKey", appBinding()).appendQueryParameter("huAdvanced", "1").build().toString();
            conn = (javax.net.ssl.HttpsURLConnection) new java.net.URL(endpoint).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(10000); conn.setReadTimeout(10000); conn.setUseCaches(false);
            conn.setRequestProperty("Accept-Encoding", "identity");
            String installation=installationId(context());
            if(installation!=null)conn.setRequestProperty("X-HotUpdate-Installation",installation);
            int status = conn.getResponseCode();
            if (status == 204) return;
            if (status != 200) throw new Exception("Recovery HTTP " + status);
            long deadline = android.os.SystemClock.elapsedRealtime() + 20000L;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            try (InputStream in = conn.getInputStream()) {
                byte[] buffer = new byte[16384]; int n;
                while ((n = in.read(buffer)) != -1) {
                    if (android.os.SystemClock.elapsedRealtime() > deadline || out.size() + n > 1048576)
                        throw new Exception("Recovery manifest limit exceeded");
                    out.write(buffer, 0, n);
                }
            }
            String envelope = new String(out.toByteArray(), StandardCharsets.UTF_8);
            // Recovery is restricted to format 4. The existing native apply
            // method still verifies signature, target, expiry, replay and blobs.
            JSONObject outer = new JSONObject(envelope);
            JSONObject candidate = new JSONObject(new String(Base64.decode(outer.getString("payload"), Base64.NO_WRAP), StandardCharsets.UTF_8));
            if (integer(candidate,"format") != 4) return;
            if (destroyed || onlineManifestApplied || busy.get()) return;
            execute("apply", new JSONArray().put(envelope).put(endpoint), new CallbackContext("native-recovery", webView) {
                @Override public void sendPluginResult(org.apache.cordova.PluginResult result) {
                    android.util.Log.i("CompanyHotUpdate", "Native recovery result: " + result.getStatus());
                }
            });
        } catch (Exception e) {
            android.util.Log.w("CompanyHotUpdate", "Native recovery check: " + e.getMessage());
        } finally { if (conn != null) conn.disconnect(); }
    }


    // Legacy file mode cannot intercept file:///android_asset requests.
    // Build a complete verified launch tree before exposing it to the WebView.
    private static final Object LOCAL_TREE_LOCK = new Object();
    private static void deleteTree(java.io.File file) throws Exception {
        if (!file.exists()) return;
        if (java.nio.file.Files.isSymbolicLink(file.toPath())) {
            java.nio.file.Files.delete(file.toPath()); return;
        }
        if (file.isDirectory()) {
            java.io.File[] children = file.listFiles();
            if (children == null) throw new Exception("Cannot list launch tree");
            for (java.io.File child : children) deleteTree(child);
        }
        if (!file.delete()) throw new Exception("Cannot delete launch tree entry");
    }
    private static void copyStream(InputStream in, java.io.File target) throws Exception {
        java.io.File parent = target.getParentFile();
        if (!parent.isDirectory() && !parent.mkdirs()) throw new Exception("Cannot create launch directory");
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(target)) {
            byte[] buffer = new byte[65536]; int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
    }
    private void copyAssets(String asset, java.io.File target) throws Exception {
        android.content.res.AssetManager assets = context().getAssets();
        String[] names = assets.list(asset);
        if (names != null && names.length > 0) {
            if (!target.isDirectory() && !target.mkdirs()) throw new Exception("Cannot create asset directory");
            for (String name : names) {
                if (name.equals(".") || name.equals("..") || name.contains("/")) throw new Exception("Invalid asset name");
                copyAssets(asset + "/" + name, new java.io.File(target, name));
            }
        } else {
            try (InputStream in = assets.open(asset)) { copyStream(in, target); }
        }
    }
    private synchronized String prepareLocalLaunch(String originalUrl) throws Exception {
        android.net.Uri uri = android.net.Uri.parse(originalUrl);
        String assetPath = uri.getPath();
        if (assetPath == null || !assetPath.startsWith("/android_asset/www/")) throw new Exception("Invalid launch URL");
        String relative = assetPath.substring("/android_asset/www/".length());
        if (!validReplacementPath(relative) || !relative.toLowerCase(java.util.Locale.ROOT).endsWith(".html"))
            throw new Exception("Invalid launch entry");
        synchronized (LOCAL_TREE_LOCK) {
            loadLaunchFiles();
            // The existing launch verifier has already checked the signature,
            // app/platform/version, expiry, replay state and all blob hashes.
            java.io.File base = new java.io.File(context().getNoBackupFilesDir(), "company-hot-update-launch");
            if (!base.isDirectory() && !base.mkdirs()) throw new Exception("Cannot create launch root");
            java.io.File active = new java.io.File(base, "www");
            java.io.File stage = new java.io.File(base, "staging");
            java.io.File previous = new java.io.File(base, "previous");
            // Never launch an unverified tree left by an interrupted activation.
            deleteTree(stage); deleteTree(previous);
            if (!stage.mkdirs()) throw new Exception("Cannot create launch staging directory");
            try {
                copyAssets("www", stage);
                for (java.util.Map.Entry<String, byte[]> e : launchFiles.entrySet()) {
                    java.io.File target = new java.io.File(stage, e.getKey());
                    if (!validReplacementPath(e.getKey()) || !target.isFile()) throw new Exception("Unknown asset: " + e.getKey());
                    try (InputStream in = new ByteArrayInputStream(e.getValue())) { copyStream(in, target); }
                }
                for (java.util.Map.Entry<String, java.io.File> e : launchBlobs.entrySet()) {
                    java.io.File target = new java.io.File(stage, e.getKey());
                    if (!(validReplacementPath(e.getKey()) || HUAdvanced.wrapperPath(e.getKey())) || !target.isFile()) throw new Exception("Unknown asset: " + e.getKey());
                    try (InputStream in = new java.io.FileInputStream(e.getValue())) { copyStream(in, target); }
                    // Verify the copied content against the content-addressed filename.
                    if (!validBlob(target, e.getValue().length(), e.getValue().getName())) throw new Exception("Launch copy failed verification");
                }
                if (!new java.io.File(stage, relative).isFile() || !new java.io.File(stage, "cordova.js").isFile())
                    throw new Exception("Launch tree incomplete");
                if (active.exists() && !active.renameTo(previous)) throw new Exception("Cannot move previous launch tree");
                if (!stage.renameTo(active)) {
                    if (previous.exists()) previous.renameTo(active);
                    throw new Exception("Cannot activate launch tree");
                }
                try { deleteTree(previous); } catch (Exception cleanup) {
                    android.util.Log.w("CompanyHotUpdate", "Old launch tree cleanup failed", cleanup);
                }
                android.net.Uri.Builder out = android.net.Uri.fromFile(new java.io.File(active, relative)).buildUpon();
                if (uri.getEncodedQuery() != null) out.encodedQuery(uri.getEncodedQuery());
                if (uri.getEncodedFragment() != null) out.encodedFragment(uri.getEncodedFragment());
                return out.build().toString();
            } finally { if (stage.exists()) try { deleteTree(stage); } catch (Exception ignored) {} }
        }
    }
    // Cordova instantiates this engine from the Android-only plugin preference.
    // The application's own config.xml and its legacy file mode remain unchanged.
    public static final class LocalEngine extends org.apache.cordova.engine.SystemWebViewEngine {
        private boolean initialLaunch;
        private boolean closed;
        private String originalEntry, resolvedEntry;
        private int generation;
        public LocalEngine(Context context, org.apache.cordova.CordovaPreferences prefs) { super(context, prefs); }
        @Override public void loadUrl(final String url, final boolean clearNavigationStack) {
            final int request = ++generation;
            if (closed) return;
            if (initialLaunch && url.equals(originalEntry) && resolvedEntry != null) {
                super.loadUrl(resolvedEntry, clearNavigationStack); return;
            }
            if (initialLaunch || !preferences.getBoolean("AndroidInsecureFileModeEnabled", false) ||
                !url.startsWith("file:///android_asset/www/")) {
                super.loadUrl(url, clearNavigationStack); return;
            }
            initialLaunch = true;
            originalEntry = url;
            org.apache.cordova.CordovaPlugin p = pluginManager.getPlugin("CompanyHotUpdate");
            if (!(p instanceof HotUpdate)) { super.loadUrl(url, clearNavigationStack); return; }
            HotUpdate updater = (HotUpdate)p;
            cordova.getThreadPool().execute(() -> {
                String resolved = url;
                try { resolved = updater.prepareLocalLaunch(url); }
                catch (Exception e) { android.util.Log.e("CompanyHotUpdate", "Cannot prepare verified local launch", e); }
                final String launch = resolved;
                android.app.Activity activity = cordova.getActivity();
                if (activity != null) activity.runOnUiThread(() -> {
                    if (!closed && request == generation) {
                        resolvedEntry = launch;
                        LocalEngine.super.loadUrl(launch, clearNavigationStack);
                    }
                });
            });
        }
        @Override public void destroy() { closed = true; ++generation; super.destroy(); }
    }

    private static final String REPLACEMENT_PREFIX = "__hotupdate__/";
    private java.util.Map<String, byte[]> launchFiles;
    private long launchExpiry;

    private String mime(String path) {
        String ext = path.substring(path.lastIndexOf('.') + 1).toLowerCase(java.util.Locale.ROOT);
        switch (ext) {
            case "js": return "application/javascript";
            case "css": return "text/css";
            case "html": case "htm": return "text/html";
            case "json": return "application/json";
            case "png": return "image/png";
            case "jpg": case "jpeg": return "image/jpeg";
            case "gif": return "image/gif";
            case "webp": return "image/webp";
            case "ico": return "image/x-icon";
            default: return null;
        }
    }
    private InputStream openBundledAsset(String path) throws Exception {
        return context().getAssets().open("www/"+path);
    }
    private boolean validSignedEntry(JSONObject entry)throws Exception {
        return HUAdvanced.validateEntry(entry,validReplacementPath(entry.getString("path")),"cordova",this::openBundledAsset);
    }
    private byte[] fetchPartialPatch(String endpoint,String hash,int size,long deadline)throws Exception {
        java.net.URI uri=new java.net.URI(endpoint);
        if(!"https".equalsIgnoreCase(uri.getScheme())||uri.getHost()==null||uri.getRawUserInfo()!=null||uri.getRawFragment()!=null)throw new Exception("Invalid HTTPS endpoint");
        if(destroyed||android.os.SystemClock.elapsedRealtime()>deadline)throw new Exception("Download interrupted");
        javax.net.ssl.HttpsURLConnection conn=(javax.net.ssl.HttpsURLConnection)new java.net.URL(endpoint+(uri.getRawQuery()==null?"?":"&")+"blob="+hash).openConnection();
        try {
            conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(15000);conn.setUseCaches(false);conn.setRequestProperty("Accept-Encoding","identity");
            if(conn.getResponseCode()!=200)throw new Exception("Partial blob unavailable");
            try(InputStream in=conn.getInputStream()){return HUBytePatch.read(in,size,()->{if(destroyed||android.os.SystemClock.elapsedRealtime()>deadline)throw new Exception("Download interrupted");});}
        }finally{conn.disconnect();}
    }
    private JSONObject advancedInventory()throws Exception {
        byte[] data=HUAdvanced.asset(this::openBundledAsset,"cordova_plugins.js",HUAdvanced.INVENTORY_MAX);
        return new JSONObject().put("framework","cordova").put("fileName","cordova_plugins.js").put("base64",Base64.encodeToString(data,Base64.NO_WRAP)).put("sha256",HUBytePatch.hash(data));
    }
    private synchronized JSONObject remotePluginConfig()throws Exception {
        loadLaunchFiles();byte[] data=null;java.io.File cached=launchBlobs.get(HUAdvanced.CONFIG);
        if(cached!=null){data=HUAdvanced.file(cached,HUAdvanced.CONFIG_MAX);if(data==null||!HUBytePatch.hash(data).equals(cached.getName()))throw new Exception("Verified remote configuration unavailable");}
        else try{data=HUAdvanced.asset(this::openBundledAsset,HUAdvanced.CONFIG,HUAdvanced.CONFIG_MAX);}catch(java.io.FileNotFoundException absent){}
        return HUAdvanced.parseConfig(data);
    }
    private boolean validReplacementPath(String path) {
        if (path == null || path.length() > 240 ||
            !path.matches("[A-Za-z0-9_-][A-Za-z0-9_./-]*") ||
            !path.substring(path.lastIndexOf('/') + 1).contains(".") || mime(path) == null)
            return false;
        for (String part : path.split("/", -1))
            if (part.isEmpty() || part.equals(".") || part.equals("..")) return false;
        return !path.equals("cordova.js") && !path.equals("cordova_plugins.js") &&
            !path.startsWith("plugins/") && !path.startsWith(REPLACEMENT_PREFIX);
    }
    private void addFile(java.util.Map<String, byte[]> files, String path, byte[] data) throws Exception {
        if (!validReplacementPath(path) || data.length < 1 || data.length > 2097152 || files.containsKey(path))
            throw new Exception("Invalid replacement file: " + path);
        try (InputStream original = context().getAssets().open("www/" + path)) { }
        files.put(path, data);
    }
    private java.util.Map<String, byte[]> releaseFiles(JSONObject p) throws Exception {
        java.util.Map<String, byte[]> files = new java.util.HashMap<>();
        long format = integer(p, "format");
        if (format == 2) {
            String path = p.getString("path");
            if (!path.endsWith(".js")) throw new Exception("Invalid legacy path");
            addFile(files, path, p.getString("source").getBytes(StandardCharsets.UTF_8));
        } else if (format == 3) {
            JSONArray entries = p.getJSONArray("files");
            if (entries.length() > 100) throw new Exception("Invalid file count");
            for (int i = 0; i < entries.length(); i++) {
                JSONObject entry = entries.getJSONObject(i);
                addFile(files, entry.getString("path"), Base64.decode(entry.getString("data"), Base64.NO_WRAP));
            }
        } else throw new Exception("Unsupported file release format");
        return files;
    }
    // Freeze the verified file set for this plugin instance, before any new install.
    private synchronized void loadLaunchFiles() {
        if (launchFiles != null) return;
        launchFiles = Collections.emptyMap();
        try {
            JSONObject identity = info();
            String prefix = statePrefix(identity.getString("version"));
            java.util.Map<String, ?> state = context().getSharedPreferences("company_hot_update", Context.MODE_PRIVATE).getAll();
            Object cached = state.get(prefix + "envelope");
            if (!(cached instanceof String)) return;
            String envelope = (String) cached;
            if (envelope.length() > 16777216 || envelope.isEmpty()) return;
            JSONObject outer = new JSONObject(envelope);
            byte[] payload = Base64.decode(outer.getString("payload"), Base64.NO_WRAP);
            byte[] signature = Base64.decode(outer.getString("signature"), Base64.NO_WRAP);
            verifyCertifiedEnvelope(outer,payload,signature);
            JSONObject p = new JSONObject(new String(payload, StandardCharsets.UTF_8));
            if (integer(p,"format") != 4) throw new Exception("Unsupported cached manifest format");
            for (String k : new String[]{"app", "platform", "version"})
                if (!identity.getString(k).equals(p.getString(k))) throw new Exception("Wrong cached target");
            long seq = integer(p,"sequence"), expires = integer(p,"expires");
            if (seq < 1 || seq > 9007199254740991L || expires <= System.currentTimeMillis()/1000L)
                throw new Exception("Invalid or expired replacement");
            String digest = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(payload), Base64.NO_WRAP);
            if (!Long.valueOf(seq).equals(state.get(prefix+"seq")) || !digest.equals(state.get(prefix+"digest")))
                throw new Exception("Replay rejected");
            if (integer(p,"format") == 4) {
                launchBlobs = Collections.unmodifiableMap(manifestFiles(p,"",false,new long[3]));
            } else launchFiles = Collections.unmodifiableMap(releaseFiles(p));
            launchExpiry = expires;
        } catch (Exception e) {
            android.util.Log.w("CompanyHotUpdate", "Replacement rejected: " + e.getMessage());
        }
    }
    private WebResourceResponse response(String path, InputStream data) {
        String type = mime(path);
        WebResourceResponse response = new WebResourceResponse(type, type.startsWith("image/") ? null : "UTF-8", data);
        java.util.Map<String,String> headers = new java.util.HashMap<>();
        headers.put("Cache-Control", "no-store, max-age=0");
        headers.put("X-Content-Type-Options", "nosniff");
        response.setResponseHeaders(headers);
        return response;
    }
    private WebResourceResponse missing() {
        return new WebResourceResponse("text/plain", "UTF-8", 404, "Not Found", Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
    }
    private synchronized WebResourceResponse serveReplacementFile(String requestedPath) {
        if (requestedPath == null) return null;
        boolean legacy = requestedPath.startsWith(REPLACEMENT_PREFIX);
        String path = legacy ? requestedPath.substring(REPLACEMENT_PREFIX.length()) : requestedPath;
        if (!legacy && path.isEmpty()) path = "index.html";
        if (!validReplacementPath(path) && !HUAdvanced.wrapperPath(path)) return legacy ? missing() : null;
        // All requests in this WebView use the same verified launch snapshot.
        // Expiry is checked when the snapshot is loaded, not between resources.
        loadLaunchFiles();
        if(HUAdvanced.wrapperPath(path) && (legacy || !launchBlobs.containsKey(path)))return legacy?missing():null;
        byte[] bytes = launchFiles.get(path);
        if (bytes != null) return response(path, new ByteArrayInputStream(bytes));
        java.io.File blob = launchBlobs.get(path);
        if (blob != null) {
            try { return response(path, new java.io.FileInputStream(blob)); }
            catch (Exception e) { return missing(); }
        }
        // Do not let a previously cached bundled response mask a later update.
        // Only handle supported files that actually exist in the APK.
        // Return null for other paths so Cordova/other plugins retain control.
        try { return response(path, context().getAssets().open("www/" + path)); }
        catch (Exception e) { return legacy ? missing() : null; }
    }
    @Override public CordovaPluginPathHandler getPathHandler() {
        return new CordovaPluginPathHandler(path -> serveReplacementFile(path));
    }

}
