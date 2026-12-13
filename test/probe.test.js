const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');

const {
  parseAndNormalizeIp,
  ipsEqual,
  timingSafeTokenEqual,
  createProbeServer
} = require('../server');

const VALID_TOKEN = crypto.randomBytes(32).toString('hex'); // 256+ bits

async function withServer(token, fn) {
  const { server } = createProbeServer({ probeToken: token });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

test('normalización y validación con ipaddr.js (IPv4, IPv4 mapeada e IPv6)', () => {
  const v4 = parseAndNormalizeIp('8.8.4.4');
  const mapped = parseAndNormalizeIp('::ffff:8.8.4.4');
  const mappedUpper = parseAndNormalizeIp('[::FFFF:8.8.4.4]');
  assert.equal(v4.canonical, '8.8.4.4');
  assert.equal(v4.isPublic, true);
  assert.equal(ipsEqual(v4, mapped), true);
  assert.equal(ipsEqual(v4, mappedUpper), true);

  const testNet = parseAndNormalizeIp('203.0.113.50');
  assert.equal(testNet.range, 'reserved');
  assert.equal(testNet.isPublic, false);

  const v6a = parseAndNormalizeIp('2001:0db8:0000:0000:0000:0000:0000:0001');
  const v6b = parseAndNormalizeIp('2001:db8::1');
  assert.equal(ipsEqual(v6a, v6b), true);
  assert.equal(v6a.range, 'reserved');
  assert.equal(v6a.isPublic, false);

  const priv = parseAndNormalizeIp('10.226.90.65');
  assert.equal(priv.range, 'private');
  assert.equal(priv.isPublic, false);

  const cgnat = parseAndNormalizeIp('100.64.10.5');
  assert.equal(cgnat.range, 'carrierGradeNat');
  assert.equal(cgnat.isPublic, false);

  assert.equal(parseAndNormalizeIp('not-an-ip;drop table'), null);
});

test('seguridad de token >= 256 bits, HTTP 404, límites y Cache-Control no-store', async () => {
  assert.equal(timingSafeTokenEqual('corto', 'corto'), false);
  assert.equal(timingSafeTokenEqual(VALID_TOKEN, VALID_TOKEN), true);

  await withServer(VALID_TOKEN, async (base) => {
    const noTok = await fetch(`${base}/probe`);
    assert.equal(noTok.status, 404);
    assert.match(noTok.headers.get('cache-control') || '', /no-store/);

    const badTok = await fetch(`${base}/probe`, { headers: { 'x-probe-token': 'wrong' } });
    assert.equal(badTok.status, 404);

    const otherPath = await fetch(`${base}/`, { headers: { 'x-probe-token': VALID_TOKEN } });
    assert.equal(otherPath.status, 404);

    const postMeth = await fetch(`${base}/probe`, { method: 'POST', headers: { 'x-probe-token': VALID_TOKEN } });
    assert.equal(postMeth.status, 404);

    const bigHeader = await fetch(`${base}/probe`, {
      headers: { 'x-probe-token': VALID_TOKEN, 'x-forwarded-for': '1.1.1.1,'.repeat(200) }
    });
    assert.equal(bigHeader.status, 400);
  });
});

test('comparación esperada sin exponer IPs ni cabeceras originales y evaluación nativa 0..3', async () => {
  await withServer(VALID_TOKEN, async (base) => {
    const expected = '203.0.113.50';
    const r = await fetch(`${base}/probe`, {
      headers: {
        'x-probe-token': VALID_TOKEN,
        'x-expected-ip': expected,
        'x-forwarded-for': '198.51.100.77, ::ffff:203.0.113.50, 172.71.195.123',
        'cf-connecting-ip': '203.0.113.50'
      }
    });
    assert.equal(r.status, 200);
    const rawText = await r.text();

    // Ninguna IP real ni cabecera en claro debe aparecer en la respuesta
    assert.equal(rawText.includes('203.0.113.50'), false);
    assert.equal(rawText.includes('172.71.195.123'), false);
    assert.equal(rawText.includes('198.51.100.77'), false);
    assert.equal(rawText.includes(VALID_TOKEN), false);

    const body = JSON.parse(rawText);
    assert.equal(body.xffCount, 3);
    assert.equal(body.xffEntries[0].isSpoofMarker, true);
    assert.equal(body.xffEntries[1].matchesExpected, true);
    assert.equal(body.cfConnectingIpMeta.matchesExpectedPublicIp, true);

    const e0 = body.expressEvaluations.find((x) => x.trustProxy === 0);
    const e1 = body.expressEvaluations.find((x) => x.trustProxy === 1);
    const e2 = body.expressEvaluations.find((x) => x.trustProxy === 2);
    const e3 = body.expressEvaluations.find((x) => x.trustProxy === 3);

    assert.equal(e0.nativeReqIpRange, 'loopback');
    assert.equal(e1.nativeReqIpTag, body.xffEntries[2].tag); // 172.71.195.123 (CF proxy)
    assert.equal(e2.matchesExpectedPublicIp, true);         // 203.0.113.50 (real client)
    assert.equal(e2.isSpoofMarker, false);
    assert.equal(e3.isSpoofMarker, true);                     // 198.51.100.77 (spoofed!)
    for (const ev of body.expressEvaluations) {
      assert.equal(ev.nativeMatchesProxyAddr, true);
    }
  });
});

test('solicitudes concurrentes con distintas IPs esperadas no interfieren entre si', async () => {
  await withServer(VALID_TOKEN, async (base) => {
    const runs = await Promise.all(
      Array.from({ length: 12 }, (_, idx) => {
        const ip = `198.51.100.${10 + idx}`;
        return fetch(`${base}/probe`, {
          headers: {
            'x-probe-token': VALID_TOKEN,
            'x-expected-ip': ip,
            'x-forwarded-for': `${ip}, 172.71.195.123`
          }
        }).then((res) => res.json());
      })
    );

    for (const body of runs) {
      const e1 = body.expressEvaluations.find((x) => x.trustProxy === 1);
      const e2 = body.expressEvaluations.find((x) => x.trustProxy === 2);
      assert.equal(e1.matchesExpectedPublicIp, false);
      assert.equal(e2.matchesExpectedPublicIp, true);
      assert.equal(e2.nativeReqIpTag, body.expectedPublicIp.tag);
    }
  });
});

test('CF-Connecting-IP manipulada, cabeceras combinadas y repeticion en dos redes', async () => {
  await withServer(VALID_TOKEN, async (base) => {
    const netA = '203.0.113.50';
    const netB = '198.51.100.200';

    // Red A con CF-Connecting-IP manipulada (198.51.100.99) + XFF combinada
    const resA1 = await fetch(`${base}/probe`, {
      headers: {
        'x-probe-token': VALID_TOKEN,
        'x-expected-ip': netA,
        'x-forwarded-for': `198.51.100.77, ${netA}, 172.71.195.123`,
        'cf-connecting-ip': '198.51.100.99'
      }
    }).then((r) => r.json());
    assert.equal(resA1.cfConnectingIpMeta.isSpoofMarker, true);
    assert.equal(resA1.cfConnectingIpMeta.matchesExpectedPublicIp, false);
    assert.equal(resA1.expressEvaluations.find((x) => x.trustProxy === 2).matchesExpectedPublicIp, true);

    // Repetición Red A y Red B debe producir tags consistentes dentro de cada red y distintos entre redes
    const resA2 = await fetch(`${base}/probe`, {
      headers: { 'x-probe-token': VALID_TOKEN, 'x-expected-ip': netA, 'x-forwarded-for': `${netA}, 172.71.195.123` }
    }).then((r) => r.json());
    const resB = await fetch(`${base}/probe`, {
      headers: { 'x-probe-token': VALID_TOKEN, 'x-expected-ip': netB, 'x-forwarded-for': `${netB}, 172.71.195.123` }
    }).then((r) => r.json());

    const tagA1 = resA1.expressEvaluations.find((x) => x.trustProxy === 2).nativeReqIpTag;
    const tagA2 = resA2.expressEvaluations.find((x) => x.trustProxy === 2).nativeReqIpTag;
    const tagB = resB.expressEvaluations.find((x) => x.trustProxy === 2).nativeReqIpTag;
    assert.equal(tagA1, tagA2);
    assert.notEqual(tagA1, tagB);
  });
});
