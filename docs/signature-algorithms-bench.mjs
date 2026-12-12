// Signature algorithm measurements for AAuth.
// Run: node signature-algorithms-bench.mjs   (Node.js 24 or later; ML-DSA needs OpenSSL 3.5)
// Prints Markdown tables: per-algorithm cost, and signature header bytes for an
// agent request whose agent token is signed with an ML-DSA-65 or an RS256 AP key.
import crypto from 'node:crypto';

const ALGS = [
  { name: 'Ed25519', gen: () => crypto.generateKeyPairSync('ed25519'), hash: null },
  { name: 'ES256', gen: () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }), hash: 'sha256', dsa: 'ieee-p1363' },
  { name: 'RS256 (2048)', gen: () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }), hash: 'sha256' },
  { name: 'RS256 (3072)', gen: () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }), hash: 'sha256' },
  { name: 'ML-DSA-44', gen: () => crypto.generateKeyPairSync('ml-dsa-44'), hash: null },
  { name: 'ML-DSA-65', gen: () => crypto.generateKeyPairSync('ml-dsa-65'), hash: null },
  { name: 'ML-DSA-87', gen: () => crypto.generateKeyPairSync('ml-dsa-87'), hash: null },
];
const byName = Object.fromEntries(ALGS.map((a) => [a.name, a]));

// An RFC 9421 signature base of the shape AAuth agents sign.
const base = Buffer.from(
  '"@method": POST\n"@authority": resource.example\n"@path": /v1/resource\n' +
  '"signature-key": sig=jwt;jwt="..."\n"@signature-params": ("@method" "@authority" "@path" "signature-key");created=1732210000'
);

const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
const time = (fn, n) => {
  for (let i = 0; i < 5; i++) fn();
  const t = [];
  for (let i = 0; i < n; i++) { const s = process.hrtime.bigint(); fn(); t.push(Number(process.hrtime.bigint() - s) / 1000); }
  return median(t); // µs
};
const opts = (a, key) => (a.dsa ? { key, dsaEncoding: a.dsa } : key);
const sign = (a, key, data) => crypto.sign(a.hash, data, opts(a, key));
const pubBytes = (j) => ({ OKP: () => Buffer.from(j.x, 'base64url').length,
  EC: () => Buffer.from(j.x, 'base64url').length + Buffer.from(j.y, 'base64url').length,
  RSA: () => Buffer.from(j.n, 'base64url').length + Buffer.from(j.e, 'base64url').length,
  AKP: () => Buffer.from(j.pub, 'base64url').length })[j.kty]();

const us = (v) => (v >= 1000 ? `${(v / 1000).toFixed(1)} ms` : `${v.toFixed(v >= 100 ? 0 : 1)} µs`);
const n = (v) => v.toLocaleString('en-US');

console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}, ${process.arch}\n`);
console.log('| Algorithm | Public key | Signature | Key generation | Sign | Verify |');
console.log('|---|--:|--:|--:|--:|--:|');
for (const a of ALGS) {
  const kp = a.gen();
  const sig = sign(a, kp.privateKey, base);
  if (!crypto.verify(a.hash, base, opts(a, kp.publicKey), sig)) throw new Error(`verify failed: ${a.name}`);
  const keygen = time(() => a.gen(), a.name.startsWith('RS') ? 40 : 500);
  const s = time(() => sign(a, kp.privateKey, base), 2000);
  const v = time(() => crypto.verify(a.hash, base, opts(a, kp.publicKey), sig), 2000);
  console.log(`| ${a.name} | ${n(pubBytes(kp.publicKey.export({ format: 'jwk' })))} B | ${n(sig.length)} B | ${us(keygen)} | ${us(s)} | ${us(v)} |`);
}

// Agent request: an agent token signed by the AP, binding the agent key in
// cnf.jwk, presented in Signature-Key; the agent signs the request.
const b64u = (b) => Buffer.from(b).toString('base64url');
const SI = 'Signature-Input: sig=("@method" "@authority" "@path" "signature-key");created=1732210000';
const line = (s) => Buffer.byteLength(s) + 2; // + CRLF
const AGENTS = [['ML-DSA-65', 'ML-DSA-65', 'ML-DSA-65'], ['ML-DSA-44', 'ML-DSA-44', 'ML-DSA-44'],
  ['RS256 (2048-bit)', 'RS256 (2048)', 'RS256'], ['ES256', 'ES256', 'ES256'], ['Ed25519', 'Ed25519', 'Ed25519']];
for (const [apName, apAlg, agents] of [['ML-DSA-65', 'ML-DSA-65', AGENTS], ['RS256 (2048)', 'RS256', AGENTS.filter((x) => ['ML-DSA-65', 'RS256'].includes(x[2]))]]) {
  const apA = byName[apName], ap = apA.gen();
  console.log(`\nAP key ${apAlg}\n\n| Agent key | Signature-Key | Signature | All three fields |`);
  console.log('|---|--:|--:|--:|');
  for (const [label, name, alg] of agents) {
    const a = byName[name], agent = a.gen();
    const jwk = { ...agent.publicKey.export({ format: 'jwk' }), alg };
    const header = { typ: 'aa-agent+jwt', alg: apAlg, kid: 'ap-key-2026-12' };
    const payload = { iss: 'https://ap.example', dwk: 'aauth-agent.json', sub: 'aauth:assistant.7f3c@ap.example',
      ps: 'https://ps.example', jti: 'b1f6c3e2-9a4d-4c7e-8f21-3d5a6b7c8e90', iat: 1732210000, exp: 1732213600, cnf: { jwk } };
    const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
    const jwt = `${input}.${b64u(sign(apA, ap.privateKey, Buffer.from(input)))}`;
    const sk = `Signature-Key: sig=jwt;jwt="${jwt}"`;
    const sg = `Signature: sig=:${sign(a, agent.privateKey, base).toString('base64')}:`;
    // Each field is counted with its name; the total adds Signature-Input and a CRLF per field.
    console.log(`| ${label} | ${n(Buffer.byteLength(sk))} B | ${n(Buffer.byteLength(sg))} B | ${n(line(SI) + line(sk) + line(sg))} B |`);
  }
}
