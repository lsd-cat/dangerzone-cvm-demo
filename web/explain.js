// Explanation of the attestation chain, and every field of /attestation
// decoded side by side (raw ⟷ decoded), recursively unwrapping base64, JSON,
// PEM, DER and the SEV-SNP report. Display only: app.js does the verifying.
import { parseReport, parseCertificate, parseCrl, hex, fromBase64, SnpVerifier, embeddedRoots, verifyReportSignature, webCrypto, productFromCpuid } from './snpverify/index.js';
import { decodeTcb } from './snpverify/report.js';

const td = new TextDecoder();
const el = (html) => { const t = document.createElement('template'); t.innerHTML = html.trim(); return t.content.firstChild; };
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const date = (s) => new Date(s * 1000).toISOString().replace('.000Z', 'Z');

// Known Fulcio / AMD certificate extension OIDs, for readable labels.
const OIDS = {
  '2.5.29.17': 'subjectAltName', '2.5.29.15': 'keyUsage', '2.5.29.37': 'extKeyUsage', '2.5.29.35': 'authorityKeyId', '2.5.29.14': 'subjectKeyId', '2.5.29.19': 'basicConstraints', '2.5.29.31': 'crlDistributionPoints', '2.5.29.20': 'crlNumber',
  '1.3.6.1.4.1.57264.1.1': 'Fulcio issuer (v1)', '1.3.6.1.4.1.57264.1.2': 'GitHub workflow trigger', '1.3.6.1.4.1.57264.1.3': 'GitHub workflow sha', '1.3.6.1.4.1.57264.1.4': 'GitHub workflow name', '1.3.6.1.4.1.57264.1.5': 'GitHub workflow repository', '1.3.6.1.4.1.57264.1.6': 'GitHub workflow ref',
  '1.3.6.1.4.1.57264.1.8': 'issuer', '1.3.6.1.4.1.57264.1.9': 'build signer URI', '1.3.6.1.4.1.57264.1.10': 'build signer digest', '1.3.6.1.4.1.57264.1.11': 'runner environment', '1.3.6.1.4.1.57264.1.12': 'source repository URI', '1.3.6.1.4.1.57264.1.13': 'source repository digest', '1.3.6.1.4.1.57264.1.14': 'source repository ref', '1.3.6.1.4.1.57264.1.15': 'source repository id', '1.3.6.1.4.1.57264.1.16': 'source repository owner URI', '1.3.6.1.4.1.57264.1.17': 'source repository owner id', '1.3.6.1.4.1.57264.1.18': 'build config URI', '1.3.6.1.4.1.57264.1.19': 'build config digest', '1.3.6.1.4.1.57264.1.20': 'build trigger', '1.3.6.1.4.1.57264.1.21': 'run invocation URI', '1.3.6.1.4.1.57264.1.22': 'source repository visibility', '1.3.6.1.4.1.57264.1.24': 'deployment environment / ref',
  '1.3.6.1.4.1.11129.2.4.2': 'CT precertificate SCTs',
  '1.3.6.1.4.1.3704.1.1': 'AMD structVersion', '1.3.6.1.4.1.3704.1.2': 'AMD productName', '1.3.6.1.4.1.3704.1.3.1': 'AMD blSPL', '1.3.6.1.4.1.3704.1.3.2': 'AMD teeSPL', '1.3.6.1.4.1.3704.1.3.3': 'AMD snpSPL', '1.3.6.1.4.1.3704.1.3.8': 'AMD ucodeSPL', '1.3.6.1.4.1.3704.1.4': 'AMD hwID',
};
const ALGS = {
  '1.2.840.113549.1.1.10': 'RSA-PSS', '1.2.840.113549.1.1.1': 'RSA', '1.2.840.10045.2.1': 'EC',
  '1.2.840.10045.4.3.2': 'ECDSA with SHA-256', '1.2.840.10045.4.3.3': 'ECDSA with SHA-384',
  '1.3.132.0.34': 'P-384', '1.2.840.10045.3.1.7': 'P-256',
};
const alg = (oid) => (ALGS[oid] ? `${ALGS[oid]} <span class="dim">${oid}</span>` : esc(oid));

// Extension values are DER: a small INTEGER is shown as a number; otherwise skip
// SEQUENCE/string/URI headers and show text if printable, else hex.
function extValue(v) {
  if (v[0] === 0x02 && v[1] === v.length - 2 && v.length <= 6) return String(v.slice(2).reduce((n, b) => n * 256 + b, 0));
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
      ['valid', `${date(c.notBefore)} → ${date(c.notAfter)}`], ['key', alg(c.spkiAlgorithm) + (c.spkiCurve ? ` · ${alg(c.spkiCurve)}` : '')],
      ['signature alg', alg(c.signatureAlgorithm.oid)], ...ext,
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


const sha256 = async (b) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)));
const ok = (b, yes, no = yes) => `<span class="${b ? 'okc' : 'badc'}">${b ? '✓' : '✗'} ${b ? yes : no}</span>`;

/** ARK → ASK → VCEK → report, each link with what was checked. Re-runs snpverify's checks for display. */
async function amdChain(a) {
  const der = Object.fromEntries((a.certs ?? []).map((c) => [c.kind, fromBase64(c.der_b64)]));
  if (!der.VCEK || !der.ASK || !der.ARK) return '<div class="kind bad">the VM served no AMD certificates</div>';
  const rb = fromBase64(a.report_b64), r = parseReport(rb);
  if (!r.ok) return `<div class="kind bad">${esc(r.error.message)}</div>`;
  const rep = r.value;
  const product = (rep.cpuid && productFromCpuid(rep.cpuid.family, rep.cpuid.model)) || 'Milan';
  const pinned = embeddedRoots(product);
  const [ark, ask, vcek] = [der.ARK, der.ASK, der.VCEK].map(parseCertificate);
  const fps = await Promise.all([der.ARK, der.ASK, der.VCEK].map(sha256));
  const pinnedFps = pinned ? await Promise.all([pinned.ark, pinned.ask].map(sha256)) : [];
  const chain = await new SnpVerifier().verifyChain({ leaf: der.VCEK, intermediate: der.ASK, root: der.ARK, crl: der.CRL, now: Math.floor(Date.now() / 1000) });
  const ek = chain.ok ? chain.value.leaf : null;
  const sig = ek ? await verifyReportSignature(rep, ek, webCrypto) : { ok: false };
  let tcb = null;
  try { tcb = decodeTcb(rep.reportedTcb, 'v0'); } catch { /* other layouts */ }
  const tcbMatch = ek && tcb && ['bootloader', 'tee', 'snp', 'microcode'].every((k) => ek.tcb[k] === tcb[k]);
  const hwMatch = ek?.hwid && hex(ek.hwid) === hex(rep.chipId.slice(0, ek.hwid.length));
  const issuerOf = (c) => [ark, ask, vcek].find((x) => hex(x.subject) === hex(c.issuer))?.subjectCN ?? '?';
  const crl = der.CRL ? parseCrl(der.CRL) : null;
  const card = (title, c, fp, checks) => `<div class="link"><div class="kind">${title}</div>${table([
    ['subject → issuer', `${esc(c.subjectCN)} → ${esc(issuerOf(c))}`],
    ['sha256', `<code>${fp}</code>`],
    ['key', alg(c.spkiAlgorithm) + (c.spkiCurve ? ` · ${alg(c.spkiCurve)}` : '')],
    ['signed with', alg(c.signatureAlgorithm.oid)],
    ['valid', `${date(c.notBefore)} → ${date(c.notAfter)}`],
    ['checks', checks.join('<br>')],
  ])}</div>`;
  const arrow = (t) => `<div class="arrow">↓ ${t}</div>`;
  return `<section class="amd"><h3>AMD chain (${esc(product)})</h3>` +
    (chain.ok ? '' : `<div class="kind bad">${esc(chain.error.message)}</div>`) +
    card('ARK · AMD root key', ark, fps[0], [ok(fps[0] === pinnedFps[0], `identical to the ${esc(product)} root pinned in this page`, 'NOT the pinned root'), ok(chain.ok, 'self-signed, signature valid')]) +
    arrow('signs (RSA-PSS, SHA-384)') +
    card('ASK · AMD SEV key', ask, fps[1], [ok(chain.ok, 'signature by the ARK valid'), ok(fps[1] === pinnedFps[1], 'identical to AMD\'s published ASK', 'differs from the published ASK'), crl ? ok(chain.ok, `not revoked (CRL ${date(crl.thisUpdate)} → ${crl.nextUpdate ? date(crl.nextUpdate) : '?'}, ${crl.revokedSerials.length} revoked, signed by the ARK)`) : '<span class="badc">no CRL</span>']) +
    arrow('signs (RSA-PSS, SHA-384)') +
    card(`VCEK · this chip's key${ek ? ` (${esc(ek.productName)})` : ''}`, vcek, fps[2], [ok(chain.ok, 'signature by the ASK valid'),
      ok(hwMatch, 'hwID = chip id in the report', 'hwID differs from the report'),
      ok(tcbMatch, `issued for TCB ${ek ? `bl ${ek.tcb.bootloader} · tee ${ek.tcb.tee} · snp ${ek.tcb.snp} · ucode ${ek.tcb.microcode}` : '?'} = the report's reported TCB`, 'TCB differs from the report')]) +
    arrow('signs (ECDSA P-384, SHA-384)') +
    `<div class="link"><div class="kind">Attestation report</div>${table([['checks', ok(sig.ok, 'signature by the VCEK valid over bytes 0x000–0x29F')], ['measurement', `<code>${hex(rep.measurement)}</code>`], ['chip id', `<code>${hex(rep.chipId)}</code>`]])}</div>` +
    '</section>';
}

/** Every field of the attestation document, raw on the left, decoded on the right. */
export async function renderDecoded(a, container) {
  container.replaceChildren();
  try { container.insertAdjacentHTML('beforeend', await amdChain(a)); } catch (e) { container.insertAdjacentHTML('beforeend', `<div class="kind bad">AMD chain: ${esc(e.message)}</div>`); }
  const order = ['protocol', 'variant', 'report_b64', 'public_key_b64', 'hpke_suite', 'report_data_scheme', 'image_digest', 'certs', 'dangerzone_image', 'build_provenance'];
  const keys = [...order.filter((k) => k in a), ...Object.keys(a).filter((k) => !order.includes(k))];
  for (const k of keys) {
    const row = el(`<section class="xrow"><h2>${esc(k)}</h2><div class="raw">${raw(a[k])}</div><div class="dec"></div></section>`);
    try { row.querySelector('.dec').innerHTML = decode(a[k], k); } catch (e) { row.querySelector('.dec').innerHTML = `<div class="kind bad">${esc(e.message)}</div>`; }
    if (k === 'report_data_scheme') row.querySelector('.dec').insertAdjacentHTML('beforeend', await bindingCheck(a));
    container.append(row);
  }
}

const short = (h, a = 8, b = 6) => (h && h.length > a + b + 1 ? `${h.slice(0, a)}…${h.slice(-b)}` : h ?? '');
const v = (s) => `<code>${esc(s)}</code>`;

/** The chain, top to bottom, with this boot's values. `f` is collected by app.js while verifying. */
export function renderChain(f, container) {
  const step = (n, title, body, what) => `<li><div class="n">${n}</div><div><h4>${title}</h4><p>${body}</p>${what ? `<p class="dim">${what}</p>` : ''}</div></li>`;
  container.innerHTML = `<ol class="chain">${[
    step(1, 'AMD hardware signs a report',
      `The CPU's security processor signs an attestation report with its VCEK, a P-384 key derived from a secret fused into this chip (${v(short(f.chipId))}) and its firmware levels (${esc(f.tcb)}). The VCEK is certified by AMD's ASK, the ASK by AMD's root ARK (RSA-4096).`,
      `Checked here: the chain up to the ARK pinned in this page, the revocation list, the report signature, VMPL ${esc(f.vmpl)} and debug off.`),
    step(2, 'The report says what booted',
      `MEASUREMENT ${v(short(f.measurement))} is the SHA-384 launch digest of everything the VM started with: Onidel's OVMF firmware, our UKI (kernel, initramfs, command line) and ${esc(f.vcpus ?? '?')} vCPUs. The host cannot change it after launch.`,
      'Anyone can recompute it: nix run .#measure.'),
    step(3, 'CI vouches for that measurement',
      `The UKI was built reproducibly from commit ${v(String(f.commit ?? '?').slice(0, 12))} by this repository's release workflow, which signed the table of expected measurements with its GitHub identity (Sigstore, keyless) and logged it in Rekor (#${esc(f.ukiLog ?? '?')}). The release ${v(f.release)} must be the latest.`,
      'Checked here: the Sigstore certificate chain, the workflow identity, the Rekor inclusion proof, that the measurement is in the table as a prod build, and that the release is the latest.'),
    step(4, 'The measured code chose the Dangerzone image',
      `The UKI contains a policy, not an image: FPF's cosign key, the Rekor key and a minimum log index. At boot it pulled ${v(f.image)}, and accepted ${v('sha256:' + short(String(f.digest ?? '').slice(7)))} only because FPF signed it and Rekor logged it at #${esc(f.dzLog)} (≥ ${esc(f.floor)}, so no rollback).`,
      'Checked here again: FPF\'s signature, the Rekor entry and its live inclusion proof, and the floor.'),
    step(5, 'The report binds this boot\'s key and that image',
      `REPORT_DATA = SHA-512(context ‖ HPKE key ‖ image digest). The HPKE key ${v(short(f.pk))} was generated inside the VM at boot and never leaves its encrypted memory; the image digest is the one from step 4.`,
      'So a document encrypted to this key can only be opened by this boot of this UKI, running that Dangerzone image.'),
    step(6, 'WEBCAT vouches for this page',
      'This page is served by the VM itself. With the WEBCAT extension, your browser checks every file against a manifest signed by the same release workflow and logged in Rekor v2, enrolled for dz.nym.re on the WEBCAT chain, and enforces the CSP.',
      'Without the extension, the page could be replaced by the server. That is the one link this page cannot check on its own.'),
  ].join('')}</ol>`;
}
