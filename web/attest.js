// Appraise the enclave's /attestation with snpverify. Endorsements (VCEK, ASK,
// ARK, CRL) come with the report when the VM serves them, else from AMD KDS
// (CORS-enabled, but rate-limited per client). Their source is not trusted:
// the chain must end at the embedded AMD root.
import { SnpVerifier, parseReport, pemToDer, fromBase64, fromHex, hex, equal, productFromCpuid, PRODUCTS } from './snpverify/index.js';
import { decodeTcb } from './snpverify/report.js';

const KDS = 'https://kdsintf.amd.com';
const CTX = new TextEncoder().encode('dz-snp-enclave/v3/report-data');
const cache = new Map(); // KDS rate-limits repeated fetches of the same VCEK

async function kds(path) {
  if (!cache.has(path)) cache.set(path, fetch(KDS + path).then(async (r) => {
    if (!r.ok) throw new Error(`AMD KDS ${r.status} for ${path}`);
    return new Uint8Array(await r.arrayBuffer());
  }));
  return cache.get(path);
}

/** Returns { att, report, product, enclavePk, expectedReportData, result, endorsementsUrl }. Throws on transport errors. */
export async function appraise(base, expectedMeasurementHex) {
  const att = await (await fetch(base + '/attestation', { cache: 'no-store' })).json();
  const enclavePk = fromBase64(att.public_key_b64);
  const evidence = fromBase64(att.report_b64);
  if (evidence.length === 0) throw new Error(`enclave has no SEV-SNP report (variant ${att.variant})`);
  const parsed = parseReport(evidence);
  if (!parsed.ok) throw new Error(parsed.error.message);
  const report = parsed.value;
  const product = (report.cpuid && productFromCpuid(report.cpuid.family, report.cpuid.model)) || 'Milan';
  const info = PRODUCTS[product];

  const tcb = decodeTcb(report.reportedTcb, info.tcbLayout);
  const hwid = hex(report.chipId.slice(0, info.hwidLength));
  const q = (info.tcbLayout === 'v1' ? `fmcSPL=${tcb.fmc}&` : '') + `blSPL=${tcb.bootloader}&teeSPL=${tcb.tee}&snpSPL=${tcb.snp}&ucodeSPL=${tcb.microcode}`;
  const vcekPath = `/vcek/v1/${product}/${hwid}?${q}`;
  const served = Object.fromEntries((att.certs ?? []).map((c) => [c.kind, fromBase64(c.der_b64)]));
  let vcek, ask, ark, crl, endorsementSource;
  if (served.VCEK && served.ASK && served.ARK && served.CRL) {
    ({ VCEK: vcek, ASK: ask, ARK: ark, CRL: crl } = served);
    endorsementSource = 'served by the VM';
  } else {
    let chainPem;
    [vcek, chainPem, crl] = await Promise.all([kds(vcekPath), kds(`/vcek/v1/${product}/cert_chain`), kds(`/vcek/v1/${product}/crl`)]);
    [ask, ark] = pemToDer(new TextDecoder().decode(chainPem));
    endorsementSource = 'fetched from AMD KDS';
  }

  // REPORT_DATA = SHA-512(ctx || HPKE key || digest of the FPF-signed image loaded at boot)
  if (!/^sha256:[0-9a-f]{64}$/.test(att.image_digest ?? '')) throw new Error('enclave did not say which Dangerzone image it loaded');
  const expectedReportData = new Uint8Array(await crypto.subtle.digest('SHA-512', new Uint8Array([...CTX, ...enclavePk, ...fromHex(att.image_digest.slice(7))])));
  const pinned = expectedMeasurementHex ? fromHex(expectedMeasurementHex.trim().toLowerCase()) : null;
  const result = await new SnpVerifier().appraise({
    evidence,
    endorsements: { vcek, ask, ark, crl },
    now: Math.floor(Date.now() / 1000),
    policy: {
      products: [product],
      measurement: pinned ? [pinned] : 'any',
      reportData: { kind: 'exact', value: expectedReportData },
      requireCrl: true,
    },
  });
  return { att, report, product, tcb, enclavePk, expectedReportData, pinned, result, vcekUrl: KDS + vcekPath, endorsementSource,
    bindingOk: equal(report.reportData, expectedReportData),
    measurementOk: pinned ? equal(report.measurement, pinned) : null };
}
