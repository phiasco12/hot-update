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
    private static final String PUBLIC_KEY = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAwaIhRorF37zV00cNScuw3DC3NUNklT4CIExVg755r5+E2gv1SXkCJVa7wrKcsRNzqGhpsGqCOfHd1GbVp5CGAe6zifD6+c6pqcUpcf1uvF7KnaZ8DPbIYgbUtXacq7nOocBDQXGODhoAcqrX+WfvxHmYl6furCTkCAAmz/9yYJAK3yBUeVnm7cug8K2cppJHBjUmmvgxBdPylb3+ja1My28yd9PO7yRj1RNOil4lrZhBmAjVF157JzsP3upHZt+jFxBXkvWuul93V/bM2AYz0hQaISi9+5g7RgywPmV4J0CEyclNwBviK/TnM1HBdkppw46RvaZE6Ph1/+tWXs10MePWbE67rT4D1z6OjkoVhK8/V93UZKPWtodYAQis+4SKMTq7zCR+LGZt3hV2kpwS6zy5zkGMOr3HRzco7qWQcqu2H9IIka6tWOiUkRI0AnpDNRFEXb/sn+sMptem6/v1YCIQQjCFd6Xo7f97zvopVYEVPs9uIjvX6u6h/s8k2yGXAgMBAAE=";
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private Context context() { return cordova.getActivity().getApplicationContext(); }
    private JSONObject info() throws Exception {
        Context c = context();
        return new JSONObject().put("app", c.getPackageName()).put("platform", "android")
            .put("version", c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName);
    }
    private void fail(CallbackContext cb, String message) { busy.set(false); cb.error(message); }
    private static long integer(JSONObject p, String k) throws Exception {
        Object value = p.get(k);
        if (!(value instanceof Integer || value instanceof Long)) throw new Exception("Invalid integer: " + k);
        return ((Number)value).longValue();
    }
    @Override public boolean execute(String action, JSONArray args, CallbackContext cb) {
        if ("getInfo".equals(action)) {
            try { cb.success(info()); } catch (Exception e) { cb.error("Cannot read application identity"); }
            return true;
        }
        if (!"apply".equals(action) &&
            !"applyCached".equals(action)) return false;
        if (!busy.compareAndSet(false, true)) { cb.error("Update in progress"); return true; }
        final boolean fromCache = "applyCached".equals(action);
        final String requestedEnvelope = args.optString(0, "");
        cordova.getThreadPool().execute(() -> {
            try {
                JSONObject currentIdentity = info();

                SharedPreferences cacheState =
                    context().getSharedPreferences(
                        "company_hot_update",
                        Context.MODE_PRIVATE
                    );

                String cacheKey =
                    "v:" + currentIdentity.getString("version") + ":envelope";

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

                if (envelope.length() > 1048576) throw new Exception("Envelope too large");
                JSONObject outer = new JSONObject(envelope);
                byte[] payload = Base64.decode(outer.getString("payload"), Base64.NO_WRAP);
                byte[] signature = Base64.decode(outer.getString("signature"), Base64.NO_WRAP);
                Signature verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode(PUBLIC_KEY, Base64.NO_WRAP))));
                verifier.update(payload);
                if (!verifier.verify(signature)) throw new Exception("Invalid signature");
                JSONObject p = new JSONObject(new String(payload, StandardCharsets.UTF_8));
                JSONObject identity = info();
                for (String k : new String[]{"app", "platform", "version"}) {
                    if (!identity.getString(k).equals(p.getString(k))) throw new Exception("Wrong update target: " + k);
                }
                long format = integer(p, "format");

                if (format != 1 && format != 2 && format != 3)
                    throw new Exception("Unsupported format");
                long sequence = integer(p,"sequence"), expires = integer(p,"expires");
                if (sequence < 1 || sequence > 9007199254740991L || expires <= System.currentTimeMillis()/1000L) throw new Exception("Invalid or expired release");
                String source = format == 1 ? p.getString("source") : "";
                if (format == 1 && (source.isEmpty() || source.getBytes(StandardCharsets.UTF_8).length > 262144)) throw new Exception("Invalid source size");
                String digest = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(payload), Base64.NO_WRAP);
                SharedPreferences state = context().getSharedPreferences("company_hot_update", Context.MODE_PRIVATE);
                String prefix = "v:" + identity.getString("version") + ":";
                long highest = state.getLong(prefix+"seq", 0);
                if (sequence < highest || (sequence == highest && !digest.equals(state.getString(prefix+"digest", "")))) throw new Exception("Replay rejected");
                // Prevent legacy releases from replacing a cumulative snapshot.
                if (format != 3) {
                    String previous = state.getString(cacheKey, "");
                    if (!previous.isEmpty()) {
                        JSONObject old = new JSONObject(previous);
                        JSONObject oldPayload = new JSONObject(new String(Base64.decode(old.getString("payload"), Base64.NO_WRAP), StandardCharsets.UTF_8));
                        if (integer(oldPayload,"format") == 3) throw new Exception("Use multi-file release format");
                    }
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
        if (!validReplacementPath(path) || data.length < 1 || data.length > 262144 || files.containsKey(path))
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
            if (entries.length() < 1 || entries.length() > 100) throw new Exception("Invalid file count");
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
            String prefix = "v:" + identity.getString("version") + ":";
            java.util.Map<String, ?> state = context().getSharedPreferences("company_hot_update", Context.MODE_PRIVATE).getAll();
            Object cached = state.get(prefix + "envelope");
            if (!(cached instanceof String)) return;
            String envelope = (String) cached;
            if (envelope.length() > 1048576 || envelope.isEmpty()) return;
            JSONObject outer = new JSONObject(envelope);
            byte[] payload = Base64.decode(outer.getString("payload"), Base64.NO_WRAP);
            byte[] signature = Base64.decode(outer.getString("signature"), Base64.NO_WRAP);
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decode(PUBLIC_KEY, Base64.NO_WRAP))));
            verifier.update(payload);
            if (!verifier.verify(signature)) throw new Exception("Invalid cached signature");
            JSONObject p = new JSONObject(new String(payload, StandardCharsets.UTF_8));
            if (integer(p,"format") == 1) return;
            for (String k : new String[]{"app", "platform", "version"})
                if (!identity.getString(k).equals(p.getString(k))) throw new Exception("Wrong cached target");
            long seq = integer(p,"sequence"), expires = integer(p,"expires");
            if (seq < 1 || seq > 9007199254740991L || expires <= System.currentTimeMillis()/1000L)
                throw new Exception("Invalid or expired replacement");
            String digest = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(payload), Base64.NO_WRAP);
            if (!Long.valueOf(seq).equals(state.get(prefix+"seq")) || !digest.equals(state.get(prefix+"digest")))
                throw new Exception("Replay rejected");
            launchFiles = Collections.unmodifiableMap(releaseFiles(p));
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
        if (!requestedPath.startsWith(REPLACEMENT_PREFIX)) return null;
        String path = requestedPath.substring(REPLACEMENT_PREFIX.length());
        if (!validReplacementPath(path)) return missing();
        loadLaunchFiles();
        byte[] bytes = launchExpiry > System.currentTimeMillis()/1000L ? launchFiles.get(path) : null;
        if (bytes != null) return response(path, new ByteArrayInputStream(bytes));
        try { return response(path, context().getAssets().open("www/" + path)); }
        catch (Exception e) { return missing(); }
    }
    @Override public CordovaPluginPathHandler getPathHandler() {
        return new CordovaPluginPathHandler(path -> serveReplacementFile(path));
    }

}
