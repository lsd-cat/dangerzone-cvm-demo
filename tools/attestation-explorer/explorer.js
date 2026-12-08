// Attestation explorer: every field of /attestation, raw on the left, decoded
// on the right, recursively unwrapping base64 / JSON / PEM / DER / SNP report.
// Display only: nothing here verifies anything (the demo page does that).
import { parseReport, parseCertificate, parseCrl, hex, fromBase64 } from '/snpverify/index.js';
import { decodeTcb } from '/snpverify/report.js';

const td = new TextDecoder();
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const el = (html) => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstChild; };
const date = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');

// Known Fulcio / AMD certificate extension OIDs, for readable labels.
const OIDS = {
  '2.5.29.17': 'subjectAltName', '2.5.29.15': 'keyUsage', '2.5.29.37': 'extKeyUsage', '2.5.29.35': 'authorityKeyId', '2.5.29.14': 'subjectKeyId', '2.5.29.19': 'basicConstraints', '2.5.29.31': 'crlDistributionPoints', '2.5.29.20': 'crlNumber',
  '1.3.6.1.4.1.57264.1.1': 'Fulcio issuer (v1)', '1.3.6.1.4.1.57264.1.2': 'GitHub workflow trigger', '1.3.6.1.4.1.57264.1.3': 'GitHub workflow sha', '1.3.6.1.4.1.57264.1.4': 'GitHub workflow name', '1.3.6.1.4.1.57264.1.5': 'GitHub workflow repository', '1.3.6.1.4.1.57264.1.6': 'GitHub workflow ref',
  '1.3.6.1.4.1.57264.1.8': 'issuer', '1.3.6.1.4.1.57264.1.9': 'build signer URI', '1.3.6.1.4.1.57264.1.10': 'build signer digest', '1.3.6.1.4.1.57264.1.11': 'runner environment', '1.3.6.1.4.1.57264.1.12': 'source repository URI', '1.3.6.1.4.1.57264.1.13': 'source repository digest', '1.3.6.1.4.1.57264.1.14': 'source repository ref', '1.3.6.1.4.1.57264.1.15': 'source repository id', '1.3.6.1.4.1.57264.1.16': 'source repository owner URI', '1.3.6.1.4.1.57264.1.17': 'source repository owner id', '1.3.6.1.4.1.57264.1.18': 'build config URI', '1.3.6.1.4.1.57264.1.19': 'build config digest', '1.3.6.1.4.1.57264.1.20': 'build trigger', '1.3.6.1.4.1.57264.1.21': 'run invocation URI', '1.3.6.1.4.1.57264.1.22': 'source repository visibility', '1.3.6.1.4.1.57264.1.24': 'deployment environment / ref',
  '1.3.6.1.4.1.11129.2.4.2': 'CT precertificate SCTs',
  '1.3.6.1.4.1.3704.1.1': 'AMD structVersion', '1.3.6.1.4.1.3704.1.2': 'AMD productName', '1.3.6.1.4.1.3704.1.3.1': 'AMD blSPL', '1.3.6.1.4.1.3704.1.3.2': 'AMD teeSPL', '1.3.6.1.4.1.3704.1.3.3': 'AMD snpSPL', '1.3.6.1.4.1.3704.1.3.8': 'AMD ucodeSPL', '1.3.6.1.4.1.3704.1.4': 'AMD hwID',
};
// Extension values are DER; skip SEQUENCE/string/URI headers, then show text if printable, else hex.
function extValue(v) {
  let i = 0;
  while (i < v.length - 1 && [0x30, 0x04, 0x0c, 0x13, 0x16, 0x86].includes(v[i])) { i++; i += v[i] & 0x80 ? 1 + (v[i] & 0x7f) : 1; }
  const body = v.slice(i);
  if (body.length && body.every((c) => c >= 0x20 && c < 0x7f)) return esc(td.decode(body));
  const s = td.decode(v).replace(/[^\x20-\x7e]/g, '');
  return s.length >= Math.min(6, v.length - 2) && s.length > 3 ? esc(s) : `<code>${hex(v)}</code>`;
}

function table(rows) {
  return `<table>${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join('')}</table>`;
}

function certView(der, label = 'X.509 certificate') {
  try {
    const c = parseCertificate(der);
    const ext = [...c.extensions.values()].map((e) => [OIDS[e.oid] ?? e.oid, extValue(e.value)]);
    return `<div class="kind">${esc(label)}</div>` + table([
      ['subject CN', esc(c.subjectCN || c.subjectName.o)], ['serial', `<code>${hex(c.serial)}</code>`],
      ['valid', `${date(c.notBefore)} → ${date(c.notAfter)}`], ['key', esc(c.spkiAlgorithm + (c.spkiCurve ? ` / ${c.spkiCurve}` : ''))],
      ['signature alg', esc(c.signatureAlgorithm.oid)], ...ext,
    ]);
  } catch (e) {
    try {
      const l = parseCrl(der);
      return `<div class="kind">CRL</div>` + table([['this update', date(l.thisUpdate)], ['next update', l.nextUpdate ? date(l.nextUpdate) : '—'], ['revoked serials', String(l.revokedSerials.length)]]);
    } catch { return `<div class="kind">DER (${der.length} bytes, not parsed: ${esc(e.message)})</div><code>${hex(der)}</code>`; }
  }
}

function reportView(b) {
  const r = parseReport(b);
  if (!r.ok) return `<div class="kind bad">${esc(r.error.message)}</div>`;
  const p = r.value, gp = p.policy, pi = p.platformInfo;
  const tcb = (raw) => { try { const t = decodeTcb(raw, 'v0'); return `bl ${t.bootloader} · tee ${t.tee} · snp ${t.snp} · ucode ${t.microcode}`; } catch { return raw.toString(16); } };
  const zero = (u) => (u.every((x) => x === 0) ? '<span class="dim">all zero (unused)</span>' : u.every((x) => x === 0xff) ? '<span class="dim">all 0xFF (no migration agent)</span>' : `<code>${hex(u)}</code>`);
  return `<div class="kind">AMD SEV-SNP attestation report (${b.length} bytes, v${p.version})</div>` + table([
    ['0x000 version', String(p.version)],
    ['0x004 guest SVN', String(p.guestSvn)],
    ['0x008 guest policy', `ABI ${gp.abiMajor}.${gp.abiMinor} · debug ${gp.debug} · SMT ${gp.smt} · migration agent ${gp.migrateMa} · single socket ${gp.singleSocket}`],
    ['0x010 family id', zero(p.familyId)], ['0x020 image id', zero(p.imageId)],
    ['0x030 VMPL', String(p.vmpl)],
    ['0x038 current TCB', tcb(p.currentTcb)],
    ['0x040 platform info', `SMT ${pi.smtEnabled} · TSME ${pi.tsmeEnabled} · ECC ${pi.eccEnabled} · ciphertext hiding ${pi.ciphertextHidingEnabled}`],
    ['0x048 signer info', `signing key ${p.signerInfo.signingKey} · mask chip key ${p.signerInfo.maskChipKey}`],
    ['0x050 REPORT_DATA', `<code>${hex(p.reportData)}</code><div class="dim">SHA-512(context ‖ HPKE key ‖ image digest), checked below</div>`],
    ['0x090 MEASUREMENT', `<code>${hex(p.measurement)}</code><div class="dim">launch digest of Onidel OVMF + this UKI + vCPUs</div>`],
    ['0x0C0 host data', zero(p.hostData)],
    ['0x0E0 ID key digest', zero(p.idKeyDigest)], ['0x110 author key digest', zero(p.authorKeyDigest)],
    ['0x140 report id', `<code>${hex(p.reportId)}</code>`], ['0x160 report id MA', zero(p.reportIdMa)],
    ['0x180 reported TCB', tcb(p.reportedTcb)],
    ['0x188 CPUID', p.cpuid ? `family 0x${p.cpuid.family.toString(16)} · model 0x${p.cpuid.model.toString(16)} · stepping ${p.cpuid.stepping}` : '—'],
    ['0x1A0 chip id', `<code>${hex(p.chipId)}</code>`],
    ['0x1E0 committed TCB', tcb(p.committedTcb)],
    ['0x2A0 signature', `ECDSA P-384, r and s little-endian, 72 bytes each, then zero padding<br><code>r ${hex(b.slice(0x2a0, 0x2a0 + 72))}</code><br><code>s ${hex(b.slice(0x2e8, 0x2e8 + 72))}</code>`],
  ]);
}

// Turn any value into decoded HTML, unwrapping layers it recognises.
function decode(v, key = '') {
  if (v === null) return '<span class="dim">null</span>';
  if (Array.isArray(v)) return v.map((x, i) => `<div class="nest"><div class="kind">[${i}]</div>${decode(x, key)}</div>`).join('');
  if (typeof v === 'object') return table(Object.entries(v).map(([k, x]) => [k, decode(x, k)]));
  if (typeof v !== 'string') return esc(v);
  if (key === 'report_b64') return reportView(fromBase64(v));
  if (/^([0-9a-f]{2})+$/.test(v)) return `<div class="kind">hex · ${v.length / 2} bytes</div><code>${v}</code>`;
  // Everything in this document is standard, padded base64.
  if (/^[A-Za-z0-9+/]{16,}={0,2}$/.test(v) && v.length % 4 === 0) {
    let b;
    try { b = fromBase64(v); } catch { b = null; }
    if (b) {
      const text = td.decode(b);
      if (/^\s*[[{]/.test(text)) { try { return `<div class="kind">base64 → JSON</div>${decode(JSON.parse(text))}`; } catch { /* not JSON */ } }
      if (text.startsWith('-----BEGIN')) {
        const der = fromBase64(text.replace(/-----[^-]+-----|\s/g, ''));
        return `<div class="kind">base64 → PEM (${esc(text.match(/BEGIN ([A-Z ]+)/)[1])})</div>` + (text.includes('CERTIFICATE') ? certView(der) : `<code>${hex(der)}</code>`);
      }
      if (b[0] === 0x30 && b.length > 100) return `<div class="kind">base64 → DER</div>${certView(b)}`;
      if (b[0] === 0x30 && b.length <= 80) return `<div class="kind">base64 → ECDSA signature (DER, ${b.length} bytes)</div><code>${hex(b)}</code>`;
      return `<div class="kind">base64 → ${b.length} bytes</div><code>${hex(b)}</code>`;
    }
  }
  if (v.includes('\n')) return `<pre>${esc(v)}</pre>`;
  return esc(v);
}

function raw(v) {
  const s = typeof v === 'string' ? v : JSON.stringify(v, null, 1);
  return `<details><summary><code>${esc(s.slice(0, 80))}${s.length > 80 ? '…' : ''}</code> <span class="dim">${s.length} chars</span></summary><pre>${esc(s)}</pre></details>`;
}

async function bindingCheck(a) {
  const ctx = new TextEncoder().encode('dz-snp-enclave/v3/report-data');
  const pk = fromBase64(a.public_key_b64), dg = Uint8Array.from(a.image_digest.slice(7).match(/../g), (h) => parseInt(h, 16));
  const want = new Uint8Array(await crypto.subtle.digest('SHA-512', new Uint8Array([...ctx, ...pk, ...dg])));
  const got = fromBase64(a.report_b64).slice(0x50, 0x90);
  const same = hex(want) === hex(got);
  return `<div class="kind ${same ? 'ok' : 'bad'}">REPORT_DATA ${same ? '=' : '≠'} SHA-512(ctx ‖ public_key ‖ image_digest)</div><code>${hex(want)}</code>`;
}

const a = await (await fetch('/attestation', { cache: 'no-store' })).json();
const order = ['protocol', 'variant', 'report_b64', 'public_key_b64', 'hpke_suite', 'report_data_scheme', 'image_digest', 'certs', 'dangerzone_image', 'build_provenance'];
const keys = [...order.filter((k) => k in a), ...Object.keys(a).filter((k) => !order.includes(k))];
const main = document.getElementById('rows');
for (const k of keys) {
  const row = el(`<section class="row"><h2>${esc(k)}</h2><div class="raw">${raw(a[k])}</div><div class="dec"></div></section>`);
  try { row.querySelector('.dec').innerHTML = decode(a[k], k); } catch (e) { row.querySelector('.dec').innerHTML = `<div class="kind bad">${esc(e.message)}</div>`; }
  if (k === 'report_data_scheme') row.querySelector('.dec').insertAdjacentHTML('beforeend', await bindingCheck(a));
  main.append(row);
}
document.getElementById('src').textContent = `${a.protocol} · fetched ${new Date().toISOString()}`;
