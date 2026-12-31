'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const https = require('node:https');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const app = require('./server');

const internals = app._internals;

test('OneDrive URL validation accepts Microsoft share hosts and rejects unrelated hosts', () => {
    assert.equal(internals.validateShareUrl('https://1drv.ms/t/example').hostname, '1drv.ms');
    assert.equal(internals.validateShareUrl('https://onedrive.live.com/:t:/g/example').hostname, 'onedrive.live.com');
    assert.throws(
        () => internals.validateShareUrl('https://gitlab.com/group/project/-/raw/main/Member.txt'),
        /redirect target host is not allowed: gitlab\.com/
    );
});

test('fetchOneDriveText rejects a GitLab override before making any network request', async () => {
    const originalGet = https.get;
    let requestCount = 0;
    https.get = function () {
        requestCount += 1;
        throw new Error('network request should not be made');
    };
    let error;
    try {
        error = await new Promise((resolve) => {
            internals.fetchOneDriveText(
                'https://gitlab.com/group/project/-/raw/main/Hash4.txt',
                1024,
                (fetchError) => resolve(fetchError)
            );
        });
    } finally {
        https.get = originalGet;
    }
    assert.match(error.message, /redirect target host is not allowed: gitlab\.com/);
    assert.equal(requestCount, 0);
});

test('OneDrive download paths reject cross-host redirects before following them', async () => {
    const originalGet = https.get;
    const redirectTarget = 'https://attacker.example/collect?token=do-not-send';
    const requests = [];
    https.get = function (url, options, callback) {
        requests.push(String(url));
        const request = new EventEmitter();
        request.setTimeout = function () {};
        request.destroy = function (error) {
            if (error) process.nextTick(() => request.emit('error', error));
        };
        process.nextTick(() => callback({
            statusCode: 302,
            headers: { location: redirectTarget },
            resume: function () {},
        }));
        return request;
    };
    try {
        const results = await Promise.all([
            new Promise((resolve) => internals.fetchDirect('https://1drv.ms/t/example', 1024, (error) => resolve(error))),
            new Promise((resolve) => internals.fetchFile('https://onedrive.live.com/download?resid=test', 1024, (error) => resolve(error))),
            new Promise((resolve) => internals.fetchApi('https://1drv.ms/t/c/0123456789ABCDEF/example', 1024, (error) => resolve(error))),
        ]);
        assert.equal(requests.length, 4, 'the API fallback may try SPO and then the legacy endpoint');
        assert.equal(requests.some((url) => url.includes('attacker.example')), false, 'no request may follow the untrusted redirect');
        for (const error of results) {
            assert.match(error.message, /redirect target host is not allowed: attacker\.example/);
            assert.doesNotMatch(error.message, /do-not-send/);
        }
    } finally {
        https.get = originalGet;
    }
});

test('legacy OneDrive API fallback stops a redirect loop after ten redirects', async () => {
    const originalGet = https.get;
    let requestCount = 0;
    https.get = function (url, options, callback) {
        requestCount += 1;
        const request = new EventEmitter();
        request.setTimeout = function () {};
        request.destroy = function (error) {
            if (error) process.nextTick(() => request.emit('error', error));
        };
        process.nextTick(() => callback({
            statusCode: 302,
            headers: { location: 'https://api.onedrive.com/redirect-loop' },
            resume: function () {},
        }));
        return request;
    };
    try {
        const error = await new Promise((resolve) => {
            internals.fetchApi('https://onedrive.live.com/share/no-cid', 1024, (fetchError) => resolve(fetchError));
        });
        assert.match(error.message, /too many redirects/);
        assert.equal(requestCount, 11);
    } finally {
        https.get = originalGet;
    }
});

test('combined OneDrive error retains both primary and fallback failures', () => {
    const error = internals.combinedFetchError(
        new Error('[onedrive] GET https://example.invalid/share?token=do-not-leak -> HTTP 429'),
        new Error('[onedrive-api] -> HTTP 400')
    );
    assert.match(error.message, /primary failed:.*HTTP 429/);
    assert.match(error.message, /fallback failed:.*HTTP 400/);
    assert.doesNotMatch(error.message, /do-not-leak/);
});

test('static allowlist parsing distinguishes valid arrays from invalid configuration', () => {
    const hash = 'b'.repeat(64);
    assert.equal(internals.parseStaticAllowlist(JSON.stringify([hash])).has(hash), true);
    assert.equal(internals.parseStaticAllowlist('[]').size, 0);
    assert.equal(internals.parseStaticAllowlist('{"hash":"' + hash + '"}'), null);
    assert.equal(internals.parseStaticAllowlist('not-json'), null);
});

test('username digest is case-insensitive and GitLab fetch rejects non-canonical sources', async () => {
    assert.equal(internals.usernameDigest('vIp11', 'salt'), internals.usernameDigest('VIP11', 'salt'));
    const originalGet = https.get;
    let requestCount = 0;
    https.get = function () { requestCount += 1; throw new Error('network request should not be made'); };
    try {
        const error = await new Promise((resolve) => {
            internals.fetchGitLabText('https://evil.example/Member.txt', 1024, (err) => resolve(err));
        });
        assert.match(error.message, /outside the canonical JVHD project/);
        assert.equal(requestCount, 0);
    } finally {
        https.get = originalGet;
    }
});

test('GitLab raw-file API accepts only the canonical project file and main ref', async () => {
    const originalGet = https.get;
    const requested = [];
    https.get = function (url, options, callback) {
        requested.push(String(url));
        const request = new EventEmitter();
        request.setTimeout = function () {};
        request.destroy = function (error) { if (error) process.nextTick(() => request.emit('error', error)); };
        const response = new EventEmitter();
        response.statusCode = 200;
        response.headers = { 'content-type': 'text/plain' };
        process.nextTick(() => {
            callback(response);
            response.emit('data', Buffer.from('["MemberOne"]'));
            response.emit('end');
        });
        return request;
    };
    try {
        const body = await new Promise((resolve, reject) => {
            internals.fetchGitLabText(
                'https://gitlab.com/api/v4/projects/binmedia-group%2Fjvhd-sever2/repository/files/Member.txt/raw?ref=main',
                1024,
                (error, value) => error ? reject(error) : resolve(value)
            );
        });
        assert.equal(body, '["MemberOne"]');
        assert.equal(requested.length, 1);
        const rejected = await new Promise(resolve => {
            internals.fetchGitLabText(
                'https://gitlab.com/api/v4/projects/other%2Fproject/repository/files/Member.txt/raw?ref=main',
                1024,
                error => resolve(error)
            );
        });
        assert.match(rejected.message, /outside the canonical JVHD project/);
        assert.equal(requested.length, 1, 'noncanonical source must not reach the network');
    } finally {
        https.get = originalGet;
    }
});
test('allowlist refresh uses recently validated cache during GitLab rate limiting, then fails closed after grace period', async () => {
    const memberCache = internals.memberCacheRef();
    const hash4Cache = internals.hash4CacheRef();
    const saltCache = internals.saltCacheRef();
    const username = 'CacheFallbackUser';
    const salt = 'cache-test-salt';
    const hash = internals.usernameDigest(username, salt);
    const saved = {
        member: { ...memberCache },
        hash4: { ...hash4Cache, list: new Set(hash4Cache.list) },
        salt: { ...saltCache },
    };
    const originalGet = https.get;
    try {
        memberCache.data = [username]; memberCache.ok = true; memberCache.error = null;
        saltCache.value = salt; saltCache.ok = true; saltCache.error = null;
        hash4Cache.list = new Set([hash]); hash4Cache.ok = true;
        hash4Cache.loadedAt = Date.now() - 120000; hash4Cache.error = null;
        https.get = function (url, options, callback) {
            const request = new EventEmitter();
            request.setTimeout = function () {};
            request.destroy = function (error) { if (error) process.nextTick(() => request.emit('error', error)); };
            process.nextTick(() => callback({ statusCode: 429, headers: {}, resume: function () {} }));
            return request;
        };
        const recent = await new Promise(resolve => internals.fetchAllowlist(resolve));
        assert.equal(recent.ok, true);
        assert.equal(recent.list.has(hash), true);
        assert.match(hash4Cache.error, /HTTP 429/);

        hash4Cache.loadedAt = Date.now() - internals.authAllowlistStaleMaxMs - 1;
        const expired = await new Promise(resolve => internals.fetchAllowlist(resolve));
        assert.equal(expired.ok, false, 'expired cache must fail closed');
        assert.equal(expired.list.size, 0);
    } finally {
        https.get = originalGet;
        Object.assign(memberCache, saved.member);
        Object.assign(hash4Cache, saved.hash4);
        Object.assign(saltCache, saved.salt);
    }
});
test('valid ALLOWLIST_STATIC keeps auth ready and serves its hash without Hash4 cache', () => {
    const script = String.raw`
        (async () => {
            const hash = 'c'.repeat(64);
            process.env.ALLOWLIST_STATIC = JSON.stringify([hash]);
            const app = require('./server');
            const internals = app._internals;
            internals.bindingStateRef().ready = true;
            internals.hash4CacheRef().ok = false;
            const ready = internals.getReadiness();
            await new Promise(resolve => app.server.listen(0, '127.0.0.1', resolve));
            try {
                const response = await fetch('http://127.0.0.1:' + app.server.address().port + '/auth/start', {
                    method: 'POST',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify({ h: hash }),
                });
                const body = await response.json();
                console.log(JSON.stringify({ authReady: ready.authReady, status: response.status, result: body.status }));
                if (!ready.authReady || response.status !== 200 || body.status !== 'bind') process.exitCode = 1;
            } finally {
                await new Promise(resolve => app.server.close(resolve));
            }
        })().catch(error => { console.error(error.message); process.exitCode = 1; });
    `;
    const child = spawnSync(process.execPath, ['-e', script], {
        cwd: __dirname,
        encoding: 'utf8',
        timeout: 5000,
    });
    assert.equal(child.status, 0, child.stderr || child.stdout);
    assert.match(child.stdout, /\{"authReady":true,"status":200,"result":"bind"\}/);
});

test('health separates binding, data-source and authentication readiness; auth remains fail-closed', async (t) => {
    const bindingState = internals.bindingStateRef();
    const memberCache = internals.memberCacheRef();
    const hash4Cache = internals.hash4CacheRef();
    const targeturlCache = internals.targeturlCacheRef();
    const saltCache = internals.saltCacheRef();

    bindingState.ready = true;
    bindingState.source = 'test';
    bindingState.loadedAt = new Date().toISOString();
    bindingState.savedAt = null;
    bindingState.error = null;
    Object.keys(internals.bindingsRef()).forEach((key) => delete internals.bindingsRef()[key]);

    memberCache.data = null;
    memberCache.loadedAt = 0;
    memberCache.ok = false;
    memberCache.error = 'test source unavailable';
    hash4Cache.list = new Set();
    hash4Cache.loadedAt = 0;
    hash4Cache.ok = false;
    hash4Cache.error = 'test allowlist unavailable';
    saltCache.value = null;
    saltCache.loadedAt = 0;
    saltCache.ok = false;
    saltCache.error = 'test salt unavailable';
    targeturlCache.data = null;
    targeturlCache.loadedAt = 0;
    targeturlCache.ok = false;
    targeturlCache.error = 'test source unavailable';

    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    t.after(() => new Promise((resolve) => app.server.close(resolve)));
    const base = `http://127.0.0.1:${app.server.address().port}`;

    const health = await fetch(base + '/health');
    const healthBody = await health.json();
    assert.equal(health.status, 200, 'Render liveness remains tied to binding readiness');
    assert.equal(healthBody.bindingReady, true);
    assert.equal(healthBody.dataSourcesReady, false);
    assert.equal(healthBody.authReady, false);

    const hash = 'a'.repeat(64);
    const originalGet = https.get;
    https.get = function () {
        const request = new EventEmitter();
        request.setTimeout = function () {};
        request.destroy = function (error) {
            if (error) process.nextTick(() => request.emit('error', error));
        };
        process.nextTick(() => request.emit('error', new Error('simulated source outage')));
        return request;
    };
    let unavailable;
    try {
        unavailable = await fetch(base + '/auth/start', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ h: hash }),
        });
    } finally {
        https.get = originalGet;
    }
    assert.equal(unavailable.status, 503);
    assert.deepEqual(await unavailable.json(), {
        status: 'unavailable',
        reason: 'auth_data_unavailable',
    });

    const username = 'MemberOne';
    const salt = 'test-salt';
    const expectedHash = internals.usernameDigest(username, salt);
    hash4Cache.list = new Set([expectedHash]);
    hash4Cache.loadedAt = Date.now();
    hash4Cache.ok = true;
    hash4Cache.error = null;
    memberCache.data = [username];
    memberCache.ok = true;
    memberCache.error = null;
    saltCache.value = salt;
    saltCache.loadedAt = Date.now();
    saltCache.ok = true;
    saltCache.error = null;
    hash4Cache.list = new Set(['f'.repeat(64)]);
    const inconsistent = await fetch(base + '/auth/start', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ h: expectedHash }),
    });
    assert.equal(inconsistent.status, 503, 'a stale Hash4 entry must fail closed');
    hash4Cache.list = new Set([expectedHash]);
    const allowed = await fetch(base + '/auth/start', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ h: expectedHash }),
    });
    assert.equal(allowed.status, 200);
    assert.equal((await allowed.json()).status, 'bind');

    const ready = internals.getReadiness();
    assert.deepEqual(ready, {
        bindingReady: true,
        dataSourcesReady: false,
        authReady: true,
    });

    targeturlCache.data = {};
    targeturlCache.ok = true;
    targeturlCache.error = null;
    assert.deepEqual(internals.getReadiness(), {
        bindingReady: true,
        dataSourcesReady: true,
        authReady: true,
    });
});
