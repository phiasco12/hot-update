'use strict';
var exec = require('cordova/exec');
var busy = false, applied = false;
function native(action, args) {
    return new Promise(function(resolve, reject) {
        exec(resolve, function(error) { reject(new Error(String(error))); }, 'CompanyHotUpdate', action, args || []);
    });
}
exports.getInfo = function() { return native('getInfo'); };
exports.checkAndApply = async function(endpoint) {
    if (busy) throw new Error('Update check already in progress');
    if (applied) return {status: 'already-applied'};
    busy = true;
    var timer;
    try {
        var url = new URL(endpoint);
        if (url.protocol !== 'https:' || url.username || url.password) throw new Error('HTTPS endpoint required');
        var info = await exports.getInfo();
        url.searchParams.set('app', info.app);
        url.searchParams.set('platform', info.platform);
        url.searchParams.set('version', info.version);
        var controller = new AbortController();
        timer = setTimeout(function() { controller.abort(); }, 15000);
        var response = await fetch(url.toString(), {cache:'no-store', credentials:'omit', redirect:'error', signal:controller.signal});
        if (response.status === 204) return {status:'no-update'};
        if (!response.ok) throw new Error('Update server HTTP ' + response.status);
        // Limit downloaded bytes before passing to the native bridge.
        if (!response.body || !response.body.getReader) throw new Error('Streaming fetch support required');
        var reader = response.body.getReader(), decoder = new TextDecoder('utf-8', {fatal:true}), length = 0, parts = [];
        while (true) {
            var chunk = await reader.read();
            if (chunk.done) break;
            length += chunk.value.byteLength;
            if (length > 1048576) { await reader.cancel(); throw new Error('Update envelope too large'); }
            parts.push(decoder.decode(chunk.value, {stream:true}));
        }
        parts.push(decoder.decode());
        var result = await native('apply', [parts.join('')]);
        applied = result.status === 'applied';
        return result;
    } finally { clearTimeout(timer); busy = false; }
};
