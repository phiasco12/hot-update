'use strict';
var exec = require('cordova/exec');
var busy = false, applied = false;
function native(action, args) {
    return new Promise(function(resolve, reject) {
        exec(resolve, function(error) { reject(new Error(String(error))); }, 'CompanyHotUpdate', action, args || []);
    });
}
exports.getInfo = function() { return native('getInfo'); };

async function applyCachedUpdate(info, reason) {

    if (info.platform !== 'android') {
        return null;
    }

    var result = await native('applyCached', []);

    if (result.status === 'applied') {

        applied = true;
        result.fallbackReason = reason;

        return result;

    }

    return null;

}
exports.checkAndApply = async function(endpoint) {
    if (busy) throw new Error('Update check already in progress');
    if (applied) return {status: 'already-applied'};
    busy = true;
    var timer;
    var info;
    var networkPhase = false;
    try {
        var url = new URL(endpoint);
        if (url.protocol !== 'https:' || url.username || url.password) throw new Error('HTTPS endpoint required');
        info = await exports.getInfo();
        url.hash = '';
        url.searchParams.delete('blob');
        url.searchParams.set('app', info.app);
        url.searchParams.set('platform', info.platform);
        url.searchParams.set('version', info.version);
        var controller = new AbortController();
        timer = setTimeout(function() { controller.abort(); }, 15000);
        networkPhase = true;

        var response = await fetch(url.toString(), {cache:'no-store', credentials:'omit', redirect:'error', signal:controller.signal});
        if (response.status === 204) {

            networkPhase = false;

            var cached = await applyCachedUpdate(
                info,
                'no-update'
            );

            return cached || {status:'no-update'};

        }
        if (!response.ok) {

            throw new Error(
                'Update server HTTP ' + response.status
            );

        }
        // Limit downloaded bytes before passing to the native bridge.
        if (!response.body || !response.body.getReader) throw new Error('Streaming fetch support required');
        var reader = response.body.getReader(), decoder = new TextDecoder('utf-8', {fatal:true}), length = 0, parts = [];
        while (true) {
            var chunk = await reader.read();
            if (chunk.done) break;
            length += chunk.value.byteLength;
            if (length > (info.platform === "android" ? 16777216 : 1048576)) { await reader.cancel(); throw new Error('Update envelope too large'); }
            parts.push(decoder.decode(chunk.value, {stream:true}));
        }
        parts.push(decoder.decode());
        networkPhase = false;

        clearTimeout(timer);

        var result = await native('apply', [parts.join(''), url.toString()]);
        applied = result.status === 'applied';
        return result;
    } catch (error) {

        clearTimeout(timer);

        if (networkPhase && info && info.platform === 'android') {

            var cached = await applyCachedUpdate(
                info,
                error && error.message
                    ? error.message
                    : String(error)
            );

            if (cached) return cached;

        }

        throw error;

    } finally {

        clearTimeout(timer);
        busy = false;

    }
};
