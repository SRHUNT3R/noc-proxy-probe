const crypto = require('crypto');
const http = require('http');
const express = require('express');
const proxyAddr = require('proxy-addr');
const ipaddr = require('ipaddr.js');

const MIN_TOKEN_BYTES = 32; // >= 256 bits
const MAX_HEADER_VALUE_LEN = 1024;
const SPOOF_TEST_IPS = ['198.51.100.77', '198.51.100.88', '198.51.100.99'];

function parseAndNormalizeIp(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let candidate = raw.trim();
  if (!candidate || candidate.length > 128) return null;

  if (candidate.startsWith('[') && candidate.includes(']')) {
    candidate = candidate.slice(1, candidate.indexOf(']'));
  } else {
    const lastColon = candidate.lastIndexOf(':');
    if (lastColon > -1 && candidate.includes('.') && candidate.indexOf(':') === lastColon) {
      candidate = candidate.slice(0, lastColon);
    }
  }

  const zoneIdx = candidate.indexOf('%');
  if (zoneIdx !== -1) candidate = candidate.slice(0, zoneIdx);
  if (!ipaddr.isValid(candidate)) return null;

  let parsed = ipaddr.parse(candidate);
  if (parsed.kind() === 'ipv6' && parsed.isIPv4MappedAddress()) {
    parsed = parsed.toIPv4Address();
  }

  const range = parsed.range();
  return {
    canonical: parsed.toString(),
    kind: parsed.kind(),
    range,
    isPublic: range === 'unicast',
    bytes: Buffer.from(parsed.toByteArray())
  };
}

function ipsEqual(a, b) {
  if (!a || !b) return false;
  if (a.bytes.length !== b.bytes.length) return false;
  return Buffer.compare(a.bytes, b.bytes) === 0;
}

function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  if (Buffer.byteLength(expected, 'utf8') < MIN_TOKEN_BYTES) return false;
  // Igualar longitud via SHA-256 para evitar filtrar longitud del secreto por tiempo
  const hA = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const hB = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(hA, hB) && provided.length === expected.length;
}

function createProbeServer({ probeToken = process.env.PROBE_TOKEN || '' } = {}) {
  const ephemeralSalt = crypto.randomBytes(32); // Efímero solo en RAM
  const hmacTag = (normObj) => {
    if (!normObj) return null;
    return crypto.createHmac('sha256', ephemeralSalt).update(normObj.canonical, 'utf8').digest('hex').slice(0, 16);
  };

  const spoofNormalized = SPOOF_TEST_IPS.map((ip) => parseAndNormalizeIp(ip)).filter(Boolean);
  const isSpoofNorm = (norm) => Boolean(norm && spoofNormalized.some((s) => ipsEqual(norm, s)));

  const app = express();
  app.disable('x-powered-by');
  app.disable('etag');

  // Sub-instancias inmutables por hop para invocar req.ip/req.ips nativos de Express sin mutar estado global
  const trustApps = [0, 1, 2, 3].map((hops) => {
    const sub = express();
    sub.set('trust proxy', hops);
    return { hops, sub };
  });

  app.use((req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    if (req.method !== 'GET' || req.path !== '/probe') {
      return res.status(404).end();
    }

    const totalHeaderSize = Object.entries(req.headers || {}).reduce(
      (sum, [k, v]) => sum + k.length + String(v || '').length,
      0
    );
    if (req.originalUrl.length > 512 || totalHeaderSize > 4096) {
      return res.status(431).json({ ok: false, error: 'Solicitud excede el tamaño permitido' });
    }

    const xffRaw = req.get('x-forwarded-for') || '';
    const cfRaw = req.get('cf-connecting-ip') || '';
    const expRaw = req.get('x-expected-ip') || '';
    if (xffRaw.length > MAX_HEADER_VALUE_LEN || cfRaw.length > 128 || expRaw.length > 128) {
      return res.status(400).json({ ok: false, error: 'Cabecera excede longitud permitida' });
    }

    const gotToken = req.get('x-probe-token') || '';
    if (!timingSafeTokenEqual(gotToken, probeToken)) {
      return res.status(404).end();
    }
    next();
  });

  app.get('/probe', (req, res) => {
    const sockNorm = parseAndNormalizeIp(req.socket && req.socket.remoteAddress);
    const expectedNorm = parseAndNormalizeIp(req.get('x-expected-ip') || '');
    const cfNorm = parseAndNormalizeIp(req.get('cf-connecting-ip') || '');
    const trueClientNorm = parseAndNormalizeIp(req.get('true-client-ip') || '');

    const rawXffList = String(req.get('x-forwarded-for') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 20);

    const xffEntries = rawXffList.map((raw, index) => {
      const norm = parseAndNormalizeIp(raw);
      return {
        index,
        validIp: Boolean(norm),
        kind: norm ? norm.kind : 'invalid',
        range: norm ? norm.range : 'invalid',
        isPublic: norm ? norm.isPublic : false,
        tag: hmacTag(norm),
        matchesExpected: expectedNorm && norm ? ipsEqual(norm, expectedNorm) : null,
        matchesCfHeader: cfNorm && norm ? ipsEqual(norm, cfNorm) : null,
        isSpoofMarker: isSpoofNorm(norm)
      };
    });

    const expressEvaluations = trustApps.map(({ hops, sub }) => {
      const scopedReq = Object.create(req);
      scopedReq.app = sub;
      const nativeIpNorm = parseAndNormalizeIp(scopedReq.ip);
      const nativeIpsList = Array.isArray(scopedReq.ips) ? scopedReq.ips : [];
      const nativeIpsNorms = nativeIpsList.map((v) => parseAndNormalizeIp(v));

      const paResolved = proxyAddr(req, (_addr, idx) => idx < hops);
      const paNorm = parseAndNormalizeIp(paResolved);

      return {
        trustProxy: hops,
        nativeReqIpValid: Boolean(nativeIpNorm),
        nativeReqIpKind: nativeIpNorm ? nativeIpNorm.kind : 'invalid',
        nativeReqIpRange: nativeIpNorm ? nativeIpNorm.range : 'invalid',
        nativeReqIpPublic: nativeIpNorm ? nativeIpNorm.isPublic : false,
        nativeReqIpTag: hmacTag(nativeIpNorm),
        nativeReqIpsCount: nativeIpsNorms.length,
        nativeReqIpsTags: nativeIpsNorms.map((n) => hmacTag(n)),
        matchesExpectedPublicIp: expectedNorm && nativeIpNorm ? ipsEqual(nativeIpNorm, expectedNorm) : null,
        isSpoofMarker: isSpoofNorm(nativeIpNorm),
        proxyAddrTag: hmacTag(paNorm),
        nativeMatchesProxyAddr: Boolean(nativeIpNorm && paNorm && ipsEqual(nativeIpNorm, paNorm))
      };
    });

    res.json({
      ok: true,
      note: 'Resultados empiricos anonimizados en RAM mediante HMAC-SHA256; no garantiza comportamiento futuro de infraestructura externa.',
      headersPresence: {
        hasXForwardedFor: rawXffList.length > 0,
        hasCfConnectingIp: Boolean(req.get('cf-connecting-ip')),
        hasTrueClientIp: Boolean(req.get('true-client-ip')),
        hasForwarded: Boolean(req.get('forwarded')),
        hasXExpectedIp: Boolean(req.get('x-expected-ip'))
      },
      socketPeer: {
        valid: Boolean(sockNorm),
        kind: sockNorm ? sockNorm.kind : 'invalid',
        range: sockNorm ? sockNorm.range : 'invalid',
        isPublic: sockNorm ? sockNorm.isPublic : false,
        tag: hmacTag(sockNorm)
      },
      expectedPublicIp: expectedNorm ? {
        valid: true,
        kind: expectedNorm.kind,
        range: expectedNorm.range,
        isPublic: expectedNorm.isPublic,
        tag: hmacTag(expectedNorm)
      } : null,
      cfConnectingIpMeta: req.get('cf-connecting-ip') ? {
        valid: Boolean(cfNorm),
        kind: cfNorm ? cfNorm.kind : 'invalid',
        range: cfNorm ? cfNorm.range : 'invalid',
        isPublic: cfNorm ? cfNorm.isPublic : false,
        tag: hmacTag(cfNorm),
        matchesExpectedPublicIp: expectedNorm && cfNorm ? ipsEqual(cfNorm, expectedNorm) : null,
        isSpoofMarker: isSpoofNorm(cfNorm)
      } : null,
      trueClientIpMeta: req.get('true-client-ip') ? {
        valid: Boolean(trueClientNorm),
        tag: hmacTag(trueClientNorm),
        matchesExpectedPublicIp: expectedNorm && trueClientNorm ? ipsEqual(trueClientNorm, expectedNorm) : null,
        isSpoofMarker: isSpoofNorm(trueClientNorm)
      } : null,
      xffCount: xffEntries.length,
      xffEntries,
      expressEvaluations
    });
  });

  const server = http.createServer({ maxHeaderSize: 8192 }, app);
  return { app, server };
}

if (require.main === module) {
  const token = process.env.PROBE_TOKEN || '';
  if (Buffer.byteLength(token, 'utf8') < MIN_TOKEN_BYTES) {
    console.error('[noc-proxy-probe] PROBE_TOKEN no configurado o menor a 256 bits; /probe respondera 404 por seguridad.');
  }
  const port = Number(process.env.PORT) || 3000;
  const { server } = createProbeServer({ probeToken: token });
  server.listen(port, '0.0.0.0', () => {
    console.log(`[noc-proxy-probe] Servicio aislado escuchando en puerto ${port}`);
  });
}

module.exports = {
  MIN_TOKEN_BYTES,
  SPOOF_TEST_IPS,
  parseAndNormalizeIp,
  ipsEqual,
  timingSafeTokenEqual,
  createProbeServer
};
