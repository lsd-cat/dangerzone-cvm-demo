import { appraise } from './attest.js';
import { verifyImageSignature, verifyLiveEntry, REKOR_URL } from './sigstore.js';
import { seal, open, generateKeyPair, cat } from './hpke.js';
import { pixelsToPdf } from './pdf.js';
import { verifyProvenance, REPO } from './provenance.js';
import { hex } from './snpverify/index.js';

const te = new TextEncoder();
const INFO_REQUEST = te.encode('dz-snp-enclave/v2/request');
const INFO_RESPONSE = te.encode('dz-snp-enclave/v2/response');
const $ = (id) => document.getElementById(id);
const short = (h, n = 16) => (h.length > 2 * n ? `${h.slice(0, n)}…${h.slice(-8)}` : h);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

let critical = true; // all checks that gate sending a document
function row(group, title) {
  const el = document.createElement('div');
  el.className = 'row';
  el.innerHTML = `<span class="st run" aria-label="running">…</span><div><div class="t">${esc(title)}</div><div class="d"></div></div>`;
  $(group).append(el);
  return (state, detail, { gate = true } = {}) => {
    const st = el.querySelector('.st');
    st.className = `st ${state}`;
    st.textContent = { ok: '✓', bad: '✗', warn: '!' }[state];
    st.setAttribute('aria-label', { ok: 'passed', bad: 'failed', warn: 'warning' }[state]);
    el.querySelector('.d').innerHTML = detail;
    if (state === 'bad' && gate) critical = false;
  };
}

const expected = new URLSearchParams(location.hash.slice(1)).get('m');
let session = null; // { enclavePk }, set only once every gating check passed
let candidate = null;
let resolveImage; // resolves to att.dangerzone_image once the report verifies, else null
const verifiedImage = new Promise((r) => { resolveImage = r; });
let boundImageDigest = null; // att.image_digest, the value hashed into REPORT_DATA

async function verify() {
  const fetchRow = row('g-hw', 'Attestation report from the VM');
  const chainRow = row('g-hw', 'Signed by this AMD chip (VCEK → ASK → ARK)');
  const policyRow = row('g-hw', 'Confidential-VM policy');
  const measRow = row('g-code', 'Launch measurement');
  const bindRow = row('g-enc', 'Encryption key belongs to this VM');
  let a;
  try {
    a = await appraise('', expected);
  } catch (e) {
    fetchRow('bad', esc(e.message));
    resolveImage(null);
    return;
  }
  const r = a.report, ok = a.result.ok, viol = ok ? [] : a.result.violations;
  fetchRow('ok', `${a.product} · report v${r.version} · VMPL ${r.vmpl} · chip <span class="mono">${short(hex(r.chipId))}</span>`);

  // Failures before the policy stage mean the report is not genuine AMD evidence.
  const chainBad = ok || a.result.stage === 'policy' ? [] : viol;
  chainRow(chainBad.length ? 'bad' : 'ok',
    chainBad.length ? esc(chainBad.map((v) => v.message).join('; '))
      : `AMD root pinned, CRL checked, certificates ${a.endorsementSource} · TCB bl ${a.tcb.bootloader} tee ${a.tcb.tee} snp ${a.tcb.snp} ucode ${a.tcb.microcode} · <a href="${esc(a.vcekUrl)}" target="_blank" rel="noopener">VCEK</a>`);

  // Measurement and key binding get their own rows below.
  const polBad = chainBad.length ? [] : viol.filter((v) => !['POLICY_MEASUREMENT_MISMATCH', 'POLICY_REPORT_DATA_MISMATCH'].includes(v.code));
  const gp = r.policy;
  polBad.length ? policyRow('bad', esc(polBad.map((v) => v.message).join('; ')))
    : policyRow(chainBad.length ? 'bad' : 'ok', `debug ${gp.debug ? 'ALLOWED' : 'off'} · migration agent ${gp.migrateMa ? 'allowed' : 'off'} · SMT ${gp.smt ? 'allowed' : 'off'} · runs at VMPL ${r.vmpl}`);

  const m = hex(r.measurement);
  // Expected measurement: the release workflow's Sigstore attestation, or a manual #m= pin.
  const ciRow = row('g-code', "Built by this repository's CI");
  if (a.pinned) measRow(a.measurementOk ? 'ok' : 'bad', `<span class="mono">${m}</span><br>${a.measurementOk ? 'matches the value pinned in the link' : 'DOES NOT match the value pinned in the link'} · variant <b>${esc(a.att.variant)}</b>`);
  try {
    const { entry, predicate: pr, logIndex } = await verifyProvenance(r.measurement, a.att.build_provenance);
    const gh = `https://github.com/${REPO}`;
    ciRow('ok', `Sigstore attestation by <a href="${gh}/blob/main/.github/workflows/release.yml" target="_blank" rel="noopener">release.yml</a> on main${logIndex ? ` · Rekor index ${esc(logIndex)}` : ''}<br>commit <a href="${gh}/commit/${esc(pr.commit)}" target="_blank" rel="noopener">${esc(String(pr.commit).slice(0, 12))}</a> · release <a href="${gh}/releases/tag/${esc(pr.release)}" target="_blank" rel="noopener">${esc(pr.release)}</a> · UKI sha256 <span class="mono">${esc(short(String(pr.uki_sha256?.[entry.variant] ?? '')))}</span>`, { gate: !a.pinned });
    if (!a.pinned) measRow(entry.variant === 'prod' ? 'ok' : 'bad', `<span class="mono">${m}</span><br>${entry.variant === 'prod' ? 'matches' : 'is a DEBUG build (ssh access), not'} the measurement CI attested for ${esc(entry.cpu)}, ${esc(entry.vcpus)} vCPU`);
  } catch (e) {
    ciRow(a.pinned ? 'warn' : 'bad', esc(e.message), { gate: !a.pinned });
    if (!a.pinned) measRow('bad', `<span class="mono">${m}</span><br>No attested build and no <code>#m=</code> pin, so the running code is unknown.`);
  }

  bindRow(a.bindingOk ? 'ok' : 'bad', `REPORT_DATA = SHA-512("dz-snp-enclave/v3/report-data" ‖ key ‖ image digest)<br>HPKE key <span class="mono">${short(hex(a.enclavePk))}</span> · ${esc(a.att.hpke_suite)}`);
  boundImageDigest = a.att.image_digest;
  resolveImage(a.bindingOk && a.result.ok !== false ? a.att.dangerzone_image : null);

  candidate = { enclavePk: a.enclavePk };
}

async function verifyDz() {
  // The image is not in the launch measurement: the measured policy (FPF key,
  // Rekor key, log-index floor) chose it at boot, and REPORT_DATA binds its digest.
  const loadedRow = row('g-dz', 'Image loaded at boot from FPF\'s registry');
  const sigRow = row('g-dz', 'Signed by Freedom of the Press Foundation');
  const logRow = row('g-dz', 'Recorded in the Rekor transparency log');
  // Resolved only when the report verified and REPORT_DATA binds att.image_digest.
  const img = await verifiedImage;
  if (!img) throw new Error('no verified attestation, so the loaded image is unknown');
  const isBound = img.digest === boundImageDigest;
  loadedRow(isBound ? 'ok' : 'bad', `${esc(img.image)}:<b>${esc(img.tag)}</b><br><span class="mono">${esc(img.digest)}</span><br>${isBound ? 'is the digest bound in the AMD-signed report' : 'is NOT the digest bound in the report'}`);
  const s = await verifyImageSignature(img);
  sigRow(s.payload.ok && s.signature.ok ? 'ok' : 'bad', `${esc(s.signature.detail)}<br>${esc(s.payload.detail)}`);
  const e = img.bundle.Payload;
  const floorOk = e.logIndex >= img.min_log_index;
  logRow(s.entry.ok && s.set.ok && floorOk ? 'ok' : 'bad', `log index <b>${e.logIndex}</b> ≥ ${esc(img.min_log_index)}, the rollback floor in the measured policy · ${esc(s.set.detail)}<br>${esc(s.entry.detail)}`);
  const live = row('g-dz', 'Entry present in the live log');
  try {
    const l = await verifyLiveEntry(img);
    live(l.same.ok && l.inclusion.ok && l.checkpoint.ok ? 'ok' : 'bad',
      `Merkle inclusion proof verified, ${esc(l.inclusion.detail)}<br>${esc(l.checkpoint.detail)} · <a href="https://search.sigstore.dev/?logIndex=${e.logIndex}" target="_blank" rel="noopener">view entry</a>`, { gate: false });
  } catch (err) {
    live('warn', `could not reach ${esc(REKOR_URL)}: ${esc(err.message)}`, { gate: false });
  }
}

function hexdump(b, n = 96) { return hex(b.slice(0, n)).replace(/(.{2})/g, '$1 ').trim() + (b.length > n ? ' …' : ''); }
const kb = (n) => (n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`);

async function convert(file) {
  if (!session) return; // only after every check passed
  const status = $('status'), drop = $('drop');
  drop.setAttribute('aria-disabled', 'true');
  $('result').innerHTML = '';
  try {
    const name = te.encode(file.name).length <= 255 ? file.name : 'document';
    const doc = new Uint8Array(await file.arrayBuffer());
    status.textContent = 'Encrypting in your browser…';
    const reply = await generateKeyPair();
    const nb = te.encode(name);
    const { envelope, enc } = await seal(session.enclavePk, INFO_REQUEST, new Uint8Array(0), cat(reply.publicKey, [nb.length], nb, doc));
    $('traffic').hidden = false;
    $('req-meta').textContent = `PUT /convert → ${kb(envelope.length)} of HPKE ciphertext (your file: ${kb(doc.length)})`;
    $('req-hex').textContent = hexdump(envelope);
    $('resp-meta').textContent = ''; $('resp-hex').textContent = '';
    status.textContent = 'Sent. Waiting in the enclave queue / converting in gVisor…';
    const t0 = performance.now();
    const res = await fetch('convert', { method: 'PUT', body: envelope });
    const body = new Uint8Array(await res.arrayBuffer());
    if (!res.ok) throw new Error(`enclave refused: ${new TextDecoder().decode(body)}`);
    $('resp-meta').textContent = `← ${kb(body.length)} of HPKE ciphertext, sealed to this page's one-time key, after ${((performance.now() - t0) / 1000).toFixed(1)} s`;
    $('resp-hex').textContent = hexdump(body);
    status.textContent = 'Decrypting and assembling the PDF…';
    const pdf = pixelsToPdf(await open(reply, INFO_RESPONSE, enc, body));
    const url = URL.createObjectURL(pdf);
    const out = name.replace(/\.[^.]+$/, '') + '-safe.pdf';
    $('result').innerHTML = `<p><a class="btn" href="${url}" download="${esc(out)}">Download ${esc(out)}</a> <span class="muted">${kb(pdf.size)}</span></p><iframe src="${url}" title="Sanitized PDF preview"></iframe>`;
    status.textContent = 'Done. The sanitized PDF was rebuilt from pixels in your browser.';
  } catch (e) {
    status.textContent = `Failed: ${e.message}`;
  } finally {
    drop.setAttribute('aria-disabled', 'false');
  }
}

function wireDrop() {
  const drop = $('drop'), file = $('file');
  const enabled = () => drop.getAttribute('aria-disabled') === 'false';
  drop.onclick = () => enabled() && file.click();
  drop.onkeydown = (e) => { if ((e.key === 'Enter' || e.key === ' ') && enabled()) { e.preventDefault(); file.click(); } };
  file.onchange = () => file.files[0] && convert(file.files[0]);
  drop.ondragover = (e) => { e.preventDefault(); if (enabled()) drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove('over'); if (enabled() && e.dataTransfer.files[0]) convert(e.dataTransfer.files[0]); };
}

wireDrop();
$('badge').onclick = () => $('panel').scrollIntoView({ behavior: 'smooth' });
await Promise.all([verify(), verifyDz().catch((e) => { row('g-dz', 'Dangerzone image')('bad', esc(e.message)); })]);
if (critical && candidate) session = candidate;
const badge = $('badge'), drop = $('drop');
if (session) {
  badge.textContent = '✓ Verified'; badge.className = 'ok';
  drop.setAttribute('aria-disabled', 'false');
  drop.textContent = 'Drop a document here, or click to choose (PDF, Office, images…)';
} else {
  badge.textContent = '✗ Not verified'; badge.className = 'bad';
  drop.textContent = 'Verification failed: documents cannot be sent to this server.';
}
