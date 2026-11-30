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

                if (format != 1 && format != 2)
                    throw new Exception("Unsupported format");
                long sequence = integer(p,"sequence"), expires = integer(p,"expires");
                if (sequence < 1 || sequence > 9007199254740991L || expires <= System.currentTimeMillis()/1000L) throw new Exception("Invalid or expired release");
                String source = p.getString("source");
                if (source.isEmpty() || source.getBytes(StandardCharsets.UTF_8).length > 262144) throw new Exception("Invalid source size");
                String digest = Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(payload), Base64.NO_WRAP);
                SharedPreferences state = context().getSharedPreferences("company_hot_update", Context.MODE_PRIVATE);
                String prefix = "v:" + identity.getString("version") + ":";
                long highest = state.getLong(prefix+"seq", 0);
                if (sequence < highest || (sequence == highest && !digest.equals(state.getString(prefix+"digest", "")))) throw new Exception("Replay rejected");
                // Format 2 installs a replacement JavaScript file.

                if (format == 2) {

                    String path = p.getString("path");

                    if (!validReplacementPath(path))
                        throw new Exception("Invalid replacement path");

                    // Only existing bundled files may be replaced.
                    try (InputStream original =
                            context().getAssets().open("www/" + path)) {
                        // Confirm original exists.
                    }

                    if (!fromCache) {

                        boolean saved = state.edit()
                            .putLong(prefix + "seq", sequence)
                            .putString(prefix + "digest", digest)
                            .putString(cacheKey, envelope)
                            .commit();

                        if (!saved)
                            throw new Exception("Cannot save replacement");

                    }

                    JSONObject out = new JSONObject()
                        .put("status", "applied")
                        .put("mode", "file-replacement")
                        .put("path", path)
                        .put("sequence", sequence)
                        .put("cached", fromCache)
                        .put("restartRequired", !fromCache &&
                            sequence > highest);

                    busy.set(false);
                    cb.success(out);
                    return;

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

    private static final String REPLACEMENT_PREFIX =
        "__hotupdate__/";

    private boolean validReplacementPath(String path) {

        if (path == null || path.length() > 240)
            return false;

        if (!path.matches(
                "[A-Za-z0-9_-][A-Za-z0-9_./-]*\\.js"))
            return false;

        for (String part : path.split("/", -1)) {

            if (part.isEmpty() ||
                part.equals(".") ||
                part.equals(".."))
                return false;

        }

        if (path.equals("cordova.js") ||
            path.equals("cordova_plugins.js") ||
            path.startsWith("plugins/") ||
            path.startsWith(REPLACEMENT_PREFIX))
            return false;

        return true;

    }

    private WebResourceResponse javascriptResponse(
            InputStream input) {

        WebResourceResponse response =
            new WebResourceResponse(
                "application/javascript",
                "UTF-8",
                input
            );

        response.setResponseHeaders(
            Collections.singletonMap(
                "Cache-Control",
                "no-store, max-age=0"
            )
        );

        return response;

    }

    private WebResourceResponse serveReplacementFile(
            String requestedPath) {

        if (!requestedPath.startsWith(REPLACEMENT_PREFIX))
            return null;

        String path = requestedPath.substring(
            REPLACEMENT_PREFIX.length()
        );

        if (!validReplacementPath(path)) {

            return javascriptResponse(
                new ByteArrayInputStream(new byte[0])
            );

        }

        try {

            JSONObject identity = info();

            SharedPreferences state =
                context().getSharedPreferences(
                    "company_hot_update",
                    Context.MODE_PRIVATE
                );

            String prefix =
                "v:" + identity.getString("version") + ":";

            String envelope = state.getString(
                prefix + "envelope",
                ""
            );

            if (!envelope.isEmpty() &&
                envelope.length() <= 1048576) {

                JSONObject outer = new JSONObject(envelope);

                byte[] payload = Base64.decode(
                    outer.getString("payload"),
                    Base64.NO_WRAP
                );

                byte[] signature = Base64.decode(
                    outer.getString("signature"),
                    Base64.NO_WRAP
                );

                Signature verifier =
                    Signature.getInstance("SHA256withRSA");

                verifier.initVerify(
                    KeyFactory.getInstance("RSA")
                        .generatePublic(
                            new X509EncodedKeySpec(
                                Base64.decode(
                                    PUBLIC_KEY,
                                    Base64.NO_WRAP
                                )
                            )
                        )
                );

                verifier.update(payload);

                if (!verifier.verify(signature))
                    throw new Exception("Invalid cached signature");

                JSONObject p = new JSONObject(
                    new String(
                        payload,
                        StandardCharsets.UTF_8
                    )
                );

                if (integer(p, "format") == 2) {

                    for (String k : new String[]{
                        "app", "platform", "version"
                    }) {

                        if (!identity.getString(k)
                                .equals(p.getString(k)))
                            throw new Exception(
                                "Wrong cached target"
                            );

                    }

                    long sequence = integer(p, "sequence");

                    long expires = integer(p, "expires");

                    if (sequence < 1 ||
                        sequence > 9007199254740991L ||
                        expires <= System.currentTimeMillis()/1000L)
                        throw new Exception(
                            "Invalid or expired replacement"
                        );

                    String digest = Base64.encodeToString(
                        MessageDigest.getInstance("SHA-256")
                            .digest(payload),
                        Base64.NO_WRAP
                    );

                    if (sequence != state.getLong(
                            prefix + "seq", 0) ||
                        !digest.equals(state.getString(
                            prefix + "digest", "")))
                        throw new Exception("Replay rejected");

                    if (path.equals(p.getString("path"))) {

                        byte[] source = p.getString("source")
                            .getBytes(StandardCharsets.UTF_8);

                        if (source.length < 1 ||
                            source.length > 262144)
                            throw new Exception(
                                "Invalid replacement size"
                            );

                        android.util.Log.i(
                            "CompanyHotUpdate",
                            "Serving replacement: " + path
                        );

                        return javascriptResponse(
                            new ByteArrayInputStream(source)
                        );

                    }

                }

            }

        } catch (Exception e) {

            android.util.Log.w(
                "CompanyHotUpdate",
                "Replacement rejected: " + e.getMessage()
            );

        }

        // No valid replacement: use original bundled file.

        try {

            android.util.Log.i(
                "CompanyHotUpdate",
                "Serving original: " + path
            );

            return javascriptResponse(
                context().getAssets().open("www/" + path)
            );

        } catch (Exception e) {

            return javascriptResponse(
                new ByteArrayInputStream(new byte[0])
            );

        }

    }

    @Override
    public CordovaPluginPathHandler getPathHandler() {

        return new CordovaPluginPathHandler(
            path -> serveReplacementFile(path)
        );

    }

}
