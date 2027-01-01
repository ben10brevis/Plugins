/**
 * NxSha Provider Plugin
 * Ported from nxsha.py and adapted to net77.js getStreams contract.
 *
 * Supports TV series only.
 * Resolves HLS (.m3u8) and MP4 sources.
 */

var BASE_URL = 'https://nxsha.space';
var TMDB_API_URL = 'https://api.themoviedb.org/3';

var UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

var AES_KEY = 'f4488ab4da401203d23baa129fc546153898162524635d6776826d0c867ccaa3';

var TIMEOUT_MS = 15000;
var searchCache = {};
var streamCache = {};

function now() {
    return Date.now();
}

function cacheGet(cache, key) {
    var item = cache[key];

    if (!item || item.expires <= now()) {
        return null;
    }

    return item.value;
}

function cacheSet(cache, key, value, ttl) {
    cache[key] = {
        value: value,
        expires: now() + ttl
    };

    return value;
}

async function fetchJson(url, options, timeoutMs) {
    var controller =
        typeof AbortController !== 'undefined'
            ? new AbortController()
            : null;

    var timer = controller
        ? setTimeout(function () {
            controller.abort();
        }, timeoutMs || TIMEOUT_MS)
        : null;

    try {
        var opts = Object.assign({}, options || {});

        if (controller) {
            opts.signal = controller.signal;
        }

        var response = await fetch(url, opts);

        if (!response.ok) {
            throw new Error(
                'HTTP ' + response.status + ' for ' + url
            );
        }

        return await response.json();

    } finally {
        if (timer) {
            clearTimeout(timer);
        }
    }
}

/* MD5 implementation for CryptoJS/OpenSSL EVP_BytesToKey */

function md5(input) {
    var bytes = [];

    for (var i = 0; i < input.length; i++) {
        bytes.push(input.charCodeAt(i) & 255);
    }

    var bitLen = bytes.length * 8;

    bytes.push(128);

    while ((bytes.length % 64) !== 56) {
        bytes.push(0);
    }

    for (var b = 0; b < 8; b++) {
        bytes.push(
            Math.floor(bitLen / Math.pow(256, b)) & 255
        );
    }

    var K = [];

    var S = [
        7, 12, 17, 22,
        5, 9, 14, 20,
        4, 11, 16, 23,
        6, 10, 15, 21
    ];

    for (var k = 0; k < 64; k++) {
        K[k] = Math.floor(
            Math.abs(Math.sin(k + 1)) * 4294967296
        ) >>> 0;
    }

    var a0 = 0x67452301;
    var b0 = 0xefcdab89;
    var c0 = 0x98badcfe;
    var d0 = 0x10325476;

    function rol(x, n) {
        return (x << n) | (x >>> (32 - n));
    }

    for (var off = 0; off < bytes.length; off += 64) {
        var M = [];

        for (var j = 0; j < 16; j++) {
            var p = off + j * 4;

            M[j] = (
                bytes[p] |
                (bytes[p + 1] << 8) |
                (bytes[p + 2] << 16) |
                (bytes[p + 3] << 24)
            ) >>> 0;
        }

        var A = a0;
        var B = b0;
        var C = c0;
        var D = d0;

        for (var n = 0; n < 64; n++) {
            var F, g, shift;

            if (n < 16) {
                F = (B & C) | (~B & D);
                g = n;
                shift = S[n % 4];

            } else if (n < 32) {
                F = (D & B) | (~D & C);
                g = (5 * n + 1) % 16;
                shift = S[4 + n % 4];

            } else if (n < 48) {
                F = B ^ C ^ D;
                g = (3 * n + 5) % 16;
                shift = S[8 + n % 4];

            } else {
                F = C ^ (B | ~D);
                g = (7 * n) % 16;
                shift = S[12 + n % 4];
            }

            var sum = (
                A + F + K[n] + M[g]
            ) >>> 0;

            var tmp = D;

            D = C;
            C = B;

            B = (
                B + rol(sum, shift)
            ) >>> 0;

            A = tmp;
        }

        a0 = (a0 + A) >>> 0;
        b0 = (b0 + B) >>> 0;
        c0 = (c0 + C) >>> 0;
        d0 = (d0 + D) >>> 0;
    }

    var words = [a0, b0, c0, d0];
    var out = '';

    for (var w = 0; w < words.length; w++) {
        for (var q = 0; q < 4; q++) {
            out += String.fromCharCode(
                (words[w] >>> (q * 8)) & 255
            );
        }
    }

    return out;
}

function evpBytesToKey(passphrase, salt) {
    var material = '';
    var previous = '';

    while (material.length < 48) {
        previous = md5(
            previous + passphrase + salt
        );

        material += previous;
    }

    return {
        key: material.slice(0, 32),
        iv: material.slice(32, 48)
    };
}

function bytesToBase64(binary) {
    if (typeof btoa === 'function') {
        return btoa(binary);
    }

    if (typeof Buffer !== 'undefined') {
        return Buffer.from(binary, 'binary').toString('base64');
    }

    throw new Error('No base64 encoder available');
}

function base64ToBytes(value) {
    var bin;

    if (typeof atob === 'function') {
        bin = atob(value);

    } else if (typeof Buffer !== 'undefined') {
        bin = Buffer.from(value, 'base64').toString('binary');

    } else {
        throw new Error('No base64 decoder available');
    }

    var out = new Uint8Array(bin.length);

    for (var i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
    }

    return out;
}

function toBinary(bytes) {
    var out = '';

    for (var i = 0; i < bytes.length; i++) {
        out += String.fromCharCode(bytes[i]);
    }

    return out;
}

function fromBinary(str) {
    var out = new Uint8Array(str.length);

    for (var i = 0; i < str.length; i++) {
        out[i] = str.charCodeAt(i) & 255;
    }

    return out;
}

async function aesCbcDecrypt(
    cipherBytes,
    keyBytes,
    ivBytes
) {
    if (
        typeof crypto !== 'undefined' &&
        crypto.subtle
    ) {
        var key = await crypto.subtle.importKey(
            'raw',
            fromBinary(keyBytes),
            { name: 'AES-CBC' },
            false,
            ['decrypt']
        );

        var plain = await crypto.subtle.decrypt(
            {
                name: 'AES-CBC',
                iv: fromBinary(ivBytes)
            },
            key,
            cipherBytes
        );

        return toBinary(new Uint8Array(plain));
    }

    if (typeof require === 'function') {
        var nodeCrypto = require('crypto');

        var decipher = nodeCrypto.createDecipheriv(
            'aes-256-cbc',
            Buffer.from(keyBytes, 'binary'),
            Buffer.from(ivBytes, 'binary')
        );

        return Buffer.concat([
            decipher.update(Buffer.from(cipherBytes)),
            decipher.final()
        ]).toString('utf8');
    }

    throw new Error(
        'AES-CBC is unavailable in this JavaScript runtime'
    );
}

async function aesCbcEncrypt(
    plainBytes,
    keyBytes,
    ivBytes
) {
    if (
        typeof crypto !== 'undefined' &&
        crypto.subtle
    ) {
        var key = await crypto.subtle.importKey(
            'raw',
            fromBinary(keyBytes),
            { name: 'AES-CBC' },
            false,
            ['encrypt']
        );

        var encrypted = await crypto.subtle.encrypt(
            {
                name: 'AES-CBC',
                iv: fromBinary(ivBytes)
            },
            key,
            plainBytes
        );

        return new Uint8Array(encrypted);
    }

    if (typeof require === 'function') {
        var nodeCrypto = require('crypto');

        var cipher = nodeCrypto.createCipheriv(
            'aes-256-cbc',
            Buffer.from(keyBytes, 'binary'),
            Buffer.from(ivBytes, 'binary')
        );

        return new Uint8Array(
            Buffer.concat([
                cipher.update(Buffer.from(plainBytes)),
                cipher.final()
            ])
        );
    }

    throw new Error(
        'AES-CBC is unavailable in this JavaScript runtime'
    );
}

async function decryptCryptoJs(ciphertext) {
    var normalized = String(ciphertext || '')
        .replace(/-/g, '+')
        .replace(/_/g, '/');

    while (normalized.length % 4) {
        normalized += '=';
    }

    var raw = base64ToBytes(normalized);

    if (raw.length < 32) {
        throw new Error('Invalid encrypted response');
    }

    var salted =
        toBinary(raw.slice(0, 8)) === 'Salted__';

    var salt = raw.slice(
        salted ? 8 : 0,
        salted ? 16 : 8
    );

    var cipherBytes = raw.slice(
        salted ? 16 : 8
    );

    var derived = evpBytesToKey(
        AES_KEY,
        toBinary(salt)
    );

    return await aesCbcDecrypt(
        cipherBytes,
        derived.key,
        derived.iv
    );
}

async function encryptCryptoJs(data) {
    var salt = new Uint8Array(8);

    if (
        typeof crypto !== 'undefined' &&
        crypto.getRandomValues
    ) {
        crypto.getRandomValues(salt);

    } else {
        for (var i = 0; i < 8; i++) {
            salt[i] = Math.floor(Math.random() * 256);
        }
    }

    var derived = evpBytesToKey(
        AES_KEY,
        toBinary(salt)
    );

    var json = unescape(
        encodeURIComponent(JSON.stringify(data))
    );

    var encrypted = await aesCbcEncrypt(
        fromBinary(json),
        derived.key,
        derived.iv
    );

    var payload =
        'Salted__' +
        toBinary(salt) +
        toBinary(encrypted);

    return bytesToBase64(payload)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=/g, '');
}

async function encodePayload(payload) {
    var data = Object.assign({}, payload, {
        _req_ts: now(),
        _req_salt: Math.random().toString(36).slice(2, 11)
    });

    return encryptCryptoJs(data);
}

var lastError = null;

async function nxApi(endpoint, payload) {
    try {
        var q = await encodePayload(payload);

        var body = await fetchJson(
            BASE_URL + endpoint + '?q=' + encodeURIComponent(q),
            {
                headers: {
                    'User-Agent': UA,
                    'Referer': BASE_URL + '/'
                }
            },
            TIMEOUT_MS
        );

        if (!body || !body._hash) {
            throw new Error(
                'Missing encrypted response envelope'
            );
        }

        var decoded = await decryptCryptoJs(body._hash);

        lastError = null;

        return JSON.parse(decoded);

    } catch (err) {
        lastError =
            endpoint + ': ' +
            (err && err.message ? err.message : String(err));

        console.error('[NxSha] ' + lastError);

        return null;
    }
}

async function getServers(
    tmdbId,
    mediaType,
    season,
    episode
) {
    var payload = {
        tmdbId: String(tmdbId),
        imdb_id: '',
        type: mediaType
    };

    if (mediaType === 'tv') {
        payload.season = season;
        payload.episode = episode;
    }

    var data = await nxApi(
        '/api/servers',
        payload
    );

    return data && Array.isArray(data.servers)
        ? data.servers
        : [];
}

async function getSources(
    scraper,
    tmdbId,
    mediaType,
    season,
    episode
) {
    var payload = {
        ex_lang: false,
        provider: scraper,
        tmdbId: String(tmdbId),
        imdb_id: '',
        type: mediaType
    };

    if (mediaType === 'tv') {
        payload.season = season;
        payload.episode = episode;
    }

    var data = await nxApi(
        '/api/sources',
        payload
    );

    return data && Array.isArray(data.sources)
        ? data.sources
        : [];
}

function normalizeTitle(value) {
    var str = String(value || '');

    return str.normalize
        ? str.normalize('NFKD')
            .replace(/[\u0300-\u036f]/g, '')
            .toLowerCase()
            .trim()
        : str.toLowerCase().trim();
}

function titleMatches(query, name) {
    var q = normalizeTitle(query);
    var n = normalizeTitle(name);

    return !!q && n.indexOf(q) >= 0;
}

async function tmdbSearchTv(query, extraArgs) {
    var apiKey = (
        extraArgs &&
        (
            extraArgs.tmdbApiKey ||
            extraArgs.tmdb_api_key
        )
    ) || '';

    var url =
        TMDB_API_URL +
        '/search/tv?query=' +
        encodeURIComponent(query);

    if (apiKey) {
        url += '&api_key=' + encodeURIComponent(apiKey);
    }

    var data = await fetchJson(
        url,
        {
            headers: {
                'User-Agent': UA,
                'Accept': 'application/json'
            }
        },
        TIMEOUT_MS
    );

    return (
        data && Array.isArray(data.results)
            ? data.results
            : []
    ).slice(0, 8);
}

async function existsOnSite(tmdbId) {
    var servers = await getServers(
        tmdbId,
        'tv',
        1,
        1
    );

    return servers.length > 0;
}

async function searchAnime(query, extraArgs) {
    var key = normalizeTitle(query);

    var cached = cacheGet(
        searchCache,
        key
    );

    if (cached) {
        return cached;
    }

    var results = [];

    try {
        var candidates = await tmdbSearchTv(
            query,
            extraArgs || {}
        );

        for (
            var i = 0;
            i < candidates.length && i < 4;
            i++
        ) {
            var item = candidates[i];

            var id = String(item.id || '');
            var name = item.name || '';

            if (
                !id ||
                !name ||
                !titleMatches(query, name)
            ) {
                continue;
            }

            if (await existsOnSite(id)) {
                results.push({
                    title: name,
                    slug: id,

                    poster: item.poster_path
                        ? 'https://image.tmdb.org/t/p/w500' +
                          item.poster_path
                        : '',

                    type: 'series',
                    provider: 'nxsha'
                });

                break;
            }
        }

    } catch (err) {
        console.error(
            '[NxSha] Search failed:',
            err && err.message ? err.message : err
        );
    }

    return cacheSet(
        searchCache,
        key,
        results,
        60 * 60 * 1000
    );
}

async function getStreams(
    tmdbId,
    mediaType,
    season,
    episode,
    extraArgs
) {
    try {
        extraArgs = extraArgs || {};

        if (
            !tmdbId ||
            (
                mediaType &&
                mediaType !== 'tv' &&
                mediaType !== 'series' &&
                mediaType !== 'anime'
            )
        ) {
            return [];
        }

        var sNum = Number(season) || 1;
        var eNum = Number(episode) || 1;

        var id = String(tmdbId).match(/(\d+)$/);

        if (!id) {
            return [];
        }

        var cacheKey =
            id[1] + ':' + sNum + ':' + eNum;

        var cached = cacheGet(
            streamCache,
            cacheKey
        );

        if (cached) {
            return cached;
        }

        var servers = await getServers(
            id[1],
            'tv',
            sNum,
            eNum
        );

        if (!servers.length) {
            return cacheSet(
                streamCache,
                cacheKey,
                [],
                10 * 60 * 1000
            );
        }

        var tasks = [];

        for (var i = 0; i < servers.length; i++) {
            var server = servers[i];

            if (
                !server ||
                !server.web_support ||
                !server.scraper
            ) {
                continue;
            }

            tasks.push(
                (async function (scraper) {
                    var sources = await getSources(
                        scraper,
                        id[1],
                        'tv',
                        sNum,
                        eNum
                    );

                    return sources.map(function (src) {
                        var url =
                            src && src.url
                                ? String(src.url)
                                : '';

                        var type = String(
                            src && src.type || ''
                        ).toLowerCase();

                        if (
                            !url ||
                            url.indexOf('goodstream.cc') >= 0 ||
                            (
                                type !== 'm3u8' &&
                                type !== 'mp4'
                            )
                        ) {
                            return null;
                        }

                        var label =
                            src.label ||
                            src.quality ||
                            '';

                        return {
                            name: (
                                scraper + ' ' + label
                            ).trim(),

                            title: (
                                scraper + ' ' + label
                            ).trim(),

                            url: url,
                            type: type,

                            format: type === 'm3u8'
                                ? 'hls'
                                : 'mp4',

                            container: type === 'm3u8'
                                ? 'hls'
                                : 'mp4',

                            streamType: type === 'm3u8'
                                ? 'HLS'
                                : 'MP4',

                            quality: label || 'Auto',

                            provider: 'nxsha',
                            server: scraper,
                            language: 'en',

                            headers: {
                                'Referer': BASE_URL + '/',
                                'Origin': BASE_URL
                            }
                        };

                    }).filter(Boolean);

                })(String(server.scraper))
            );
        }

        var batches = await Promise.all(tasks);

        var streams = [];
        var seen = {};

        for (var b = 0; b < batches.length; b++) {
            for (
                var j = 0;
                j < batches[b].length;
                j++
            ) {
                var stream = batches[b][j];

                if (seen[stream.url]) {
                    continue;
                }

                seen[stream.url] = true;
                streams.push(stream);
            }
        }

        cacheSet(
            streamCache,
            cacheKey,
            streams,
            10 * 60 * 1000
        );

        console.log(
            '[NxSha] Discovered ' +
            streams.length +
            ' stream(s)'
        );

        return streams;

    } catch (err) {
        console.error(
            '[NxSha] getStreams failed:',
            err && err.message ? err.message : err
        );

        return [];
    }
}

/* Exports */

if (
    typeof module !== 'undefined' &&
    module.exports
) {
    module.exports = {
        getStreams: getStreams,
        searchAnime: searchAnime
    };
}

if (typeof globalThis !== 'undefined') {
    globalThis.getStreams = getStreams;
    globalThis.searchAnime = searchAnime;
}
