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

// Optional callbacks; exceptions in the host UI must not affect installation.
function notify(options, name, value) {
    if (!options || typeof options[name] !== 'function') return;
    try { var r = options[name](value); if (r && typeof r.catch === 'function') r.catch(function(){}); } catch (_) {}
}
exports.getProgress = function() { return native('getProgress'); };
async function applyWithProgress(args, options, info, action) {
    var interval, polling = false, finished = false;
    if ((info.platform === 'android' || info.platform === 'ios') && options && typeof options.onProgress === 'function') {
        notify(options,'onProgress',{phase:'starting',processedFiles:0,totalFiles:0,downloadedBytes:0});
        interval = setInterval(async function() {
            if (polling || finished) return;
            polling = true;
            try { var p = await exports.getProgress(); if (!finished) notify(options,'onProgress',p); } catch (_) {} finally { polling = false; }
        }, 500);
    }
    try { return await native(action || 'apply',args); }
    finally { finished = true; if (interval) clearInterval(interval); }
}

exports.checkAndApply = async function(endpoint, options) {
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
        // iOS uses the native bounded HTTPS client, without a JavaScript fetch.
        if (info.platform === 'ios') {
            var iosResult = await applyWithProgress([url.toString()], options, info, 'check');
            applied = iosResult.status === 'applied' && iosResult.restartRequired === true;
            return iosResult;
        }
        url.searchParams.delete('appKey');
        if (info.platform === 'android') {
            if (!/^hu_[0-9a-f]{32}$/.test(info.appKey || '')) throw new Error('HotUpdateAppKey is missing from native config.xml');
            url.searchParams.set('appKey', info.appKey);
        }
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

        var result = await applyWithProgress([parts.join(''), url.toString()], options, info);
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

var originalCheckAndApply = exports.checkAndApply;
exports.checkAndApply = async function(endpoint, options) {
    var identity;
    if (options && typeof options.onReport === 'function') { try { identity = await exports.getInfo(); } catch (_) {} }
    try {
        var result = await originalCheckAndApply(endpoint, options);
        notify(options,'onProgress',{phase:'finished',result:result});
        notify(options,'onReport',{app:identity && identity.app,platform:identity && identity.platform,version:identity && identity.version,status:result.status,sequence:result.sequence,mode:result.mode,cached:result.cached,restartRequired:result.restartRequired,downloadedFiles:result.downloadedFiles,downloadedBytes:result.downloadedBytes,reusedFiles:result.reusedFiles});
        return result;
    } catch (error) {
        notify(options,'onProgress',{phase:'failed'});
        notify(options,'onReport',{app:identity && identity.app,platform:identity && identity.platform,version:identity && identity.version,status:'failed'});
        throw error;
    }
};

// HU_IOS_NATIVE_ROUTE_112: preserve the Android path, use the tested native iOS action.
var hu112PreviousCheck = exports.checkAndApply;
var hu112IosBusy = false;
exports.checkAndApply = async function(endpoint, options) {
    if (require('cordova').platformId !== 'ios') {
        return hu112PreviousCheck(endpoint, options);
    }
    if (hu112IosBusy) throw new Error('Update check already in progress');
    hu112IosBusy = true;
    var interval, polling = false, finished = false;
    try {
        if (options && typeof options.onProgress === 'function') {
            notify(options, 'onProgress', {phase:'starting'});
            interval = setInterval(async function() {
                if (polling || finished) return;
                polling = true;
                try {
                    var p = await native('getProgress');
                    if (!finished) notify(options, 'onProgress', p);
                } catch (_) {} finally { polling = false; }
            }, 500);
        }
        var result = await native('check', [endpoint]);
        notify(options, 'onProgress', {phase:'finished',result:result});
        if (options && typeof options.onReport === 'function') {
            var identity;
            try { identity = await native('getInfo'); } catch (_) {}
            notify(options,'onReport',{app:identity && identity.app,platform:'ios',version:identity && identity.version,status:result.status,sequence:result.sequence,mode:result.mode,cached:result.cached,restartRequired:result.restartRequired,downloadedFiles:result.downloadedFiles,downloadedBytes:result.downloadedBytes,reusedFiles:result.reusedFiles});
        }
        return result;
    } catch (error) {
        notify(options,'onProgress',{phase:'failed'});
        notify(options,'onReport',{platform:'ios',status:'failed'});
        throw error;
    } finally {
        finished = true;
        if (interval) clearInterval(interval);
        hu112IosBusy = false;
    }
};
