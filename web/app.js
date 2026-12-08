import { appraise } from './attest.js';
import { verifyImageSignature, verifyLiveEntry, REKOR_URL } from './sigstore.js';
import { seal, open, generateKeyPair, cat } from './hpke.js';
import { pixelsToPdf, pages, pageCanvas } from './pdf.js';
import { verifyProvenance, REPO } from './provenance.js';
import { hex } from './snpverify/index.js';
import { renderChain, renderDecoded } from './explain.js';

const te = new TextEncoder();
const INFO_REQUEST = te.encode('dz-snp-enclave/v2/request');
const INFO_RESPONSE = te.encode('dz-snp-enclave/v2/response');
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const short = (h, a = 6, b = 4) => (h.length > a + b + 1 ? `${h.slice(0, a)}…${h.slice(-b)}` : h);
const mono = (s) => `<span class="mono">${esc(s)}</span>`;
const link = (href, text) => `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(text)}</a>`;
const GH = `https://github.com/${REPO}`;
const PREVIEW_PAGES = 10; // each page is a full-resolution bitmap; cap memory

// One row: status, key, one-line value; details expand on click.
let critical = true; // false once any gating check fails
const rows = [];
function row(group, key) {
  const el = document.createElement('details');
  el.className = 'row';
  el.dataset.state = 'run';
  el.innerHTML = `<summary><span class="st run" role="img" aria-label="checking">…</span><span class="k">${esc(key)}</span><span class="v">checking</span></summary><div class="more"></div>`;
  $(group).append(el);
  const set = (state, value, details = [], { gate = true } = {}) => {
    el.dataset.state = state;
    const st = el.querySelector('.st');
    st.className = `st ${state}`;
    st.textContent = { ok: '✓', bad: '✗', warn: '!', skip: '–' }[state];
    st.setAttribute('aria-label', { ok: 'passed', bad: 'failed', warn: 'warning', skip: 'not checked' }[state]);
    el.querySelector('.v').innerHTML = value;
    el.querySelector('.more').innerHTML = details.length ? `<dl>${details.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>` : '';
    if ((state === 'bad' || state === 'skip') && gate) critical = false;
  };
  rows.push({ el, set });
  return set;
}
// The first pending row shows why; the rest are marked as not checked.
const failPending = (why) => rows.filter((r) => r.el.dataset.state === 'run').forEach((r, i) => (i ? r.set('skip', 'not checked') : r.set('bad', esc(why))));

const R = {
  report: row('g-hw', 'Report'), amd: row('g-hw', 'Signed'), policy: row('g-hw', 'Policy'),
  ukiRun: row('g-uki', 'Running'), ukiSig: row('g-uki', 'Signed'), ukiLog: row('g-uki', 'Logged'), ukiNew: row('g-uki', 'Fresh'),
  dzRun: row('g-dz', 'Running'), dzSig: row('g-dz', 'Signed'), dzLog: row('g-dz', 'Logged'), dzNew: row('g-dz', 'Fresh'),
  bind: row('g-bind', 'Bound'),
};

const pinned = new URLSearchParams(location.hash.slice(1)).get('m');
const F = {}; // this boot's values, for the explanation dialog
let session = null; // { enclavePk }, set only once every gating check passed

async function verifyHardware() {
  const a = await appraise('', pinned);
  const r = a.report, ok = a.result.ok, viol = ok ? [] : a.result.violations;
  Object.assign(F, { att: a.att, chipId: hex(r.chipId), vmpl: r.vmpl, measurement: hex(r.measurement), pk: hex(a.enclavePk),
    tcb: `bl ${a.tcb.bootloader} · tee ${a.tcb.tee} · snp ${a.tcb.snp} · ucode ${a.tcb.microcode}` });
  R.report('ok', `${esc(a.product)} · v${r.version} · chip ${mono(short(hex(r.chipId), 4, 4))}`,
    [['chip id', mono(hex(r.chipId))], ['measurement', mono(hex(r.measurement))], ['TCB', `bl ${a.tcb.bootloader} · tee ${a.tcb.tee} · snp ${a.tcb.snp} · ucode ${a.tcb.microcode}`]]);
  // Failures before the policy stage mean the report is not genuine AMD evidence.
  const chainBad = ok || a.result.stage === 'policy' ? [] : viol;
  R.amd(chainBad.length ? 'bad' : 'ok', chainBad.length ? esc(chainBad.map((v) => v.message).join('; ')) : 'AMD · VCEK → ASK → ARK',
    [['root', 'AMD ARK, pinned in this page'], ['revocation', 'CRL checked'], ['certificates', `${esc(a.endorsementSource)} · ${link(a.vcekUrl, 'VCEK')}`]]);
  const polBad = chainBad.length ? [] : viol.filter((v) => !['POLICY_MEASUREMENT_MISMATCH', 'POLICY_REPORT_DATA_MISMATCH'].includes(v.code));
  const gp = r.policy;
  R.policy(polBad.length || chainBad.length ? 'bad' : 'ok', polBad.length ? esc(polBad.map((v) => v.message).join('; ')) : `VMPL ${r.vmpl} · debug ${gp.debug ? 'ON' : 'off'}`,
    [['debug', gp.debug ? 'allowed' : 'off'], ['migration agent', gp.migrateMa ? 'allowed' : 'off'], ['SMT', gp.smt ? 'allowed' : 'off'], ['VMPL', String(r.vmpl)]]);
  R.bind(a.bindingOk ? 'ok' : 'bad', `H(key ‖ image) = report data`,
    [['scheme', esc(a.att.report_data_scheme)], ['HPKE key', mono(hex(a.enclavePk))], ['image', mono(a.att.image_digest)], ['suite', esc(a.att.hpke_suite)]]);
  if (!chainBad.length && !polBad.length && a.bindingOk) return a;
  throw new Error('the hardware report did not verify');
}

async function verifyUki(a) {
  const m = hex(a.report.measurement);
  if (pinned) R.ukiRun(a.measurementOk ? 'ok' : 'bad', `${mono(short(m))} ${a.measurementOk ? '= #m pin' : '≠ #m pin'}`, [['measurement', mono(m)], ['expected', mono(pinned)]]);
  let p;
  try {
    p = await verifyProvenance(a.report.measurement, a.att.build_provenance);
  } catch (e) {
    for (const s of [R.ukiSig, R.ukiLog, R.ukiNew]) s(pinned ? 'warn' : 'bad', esc(e.message), [], { gate: !pinned });
    if (!pinned) R.ukiRun('bad', 'unknown build', [['measurement', mono(m)]]);
    return;
  }
  const { entry: e, predicate: pr, log } = p;
  Object.assign(F, { commit: pr.commit, release: pr.release, ukiLog: log.index, vcpus: e.vcpus });
  if (!pinned) R.ukiRun(e.variant === 'prod' ? 'ok' : 'bad', `${e.variant === 'prod' ? 'prod' : 'DEBUG'} · ${mono(short(m))}`,
    [['measurement', mono(m)], ['build', `${esc(e.variant)} · ${esc(e.cpu)} · ${esc(e.vcpus)} vCPU`], ['UKI sha256', mono(pr.uki_sha256?.[e.variant] ?? '')], ['rebuild', '<code>nix build .#uki-v2-prod</code>']]);
  R.ukiSig('ok', 'CI · keyless',
    [['identity', link(`${GH}/blob/main/.github/workflows/release.yml`, `${REPO} release.yml @ main`)], ['method', 'Sigstore keyless (GitHub OIDC)'], ['commit', link(`${GH}/commit/${pr.commit}`, String(pr.commit).slice(0, 12))], ['release', link(`${GH}/releases/tag/${pr.release}`, pr.release)]]);
  R.ukiLog('ok', `Rekor #${esc(log.index)}`,
    [['log', esc(log.origin)], ['time', esc(log.time ?? 'TSA')], ['proof', `inclusion in a signed tree head of size ${esc(log.treeSize)}`]]);
  try {
    const latest = (await (await fetch(`https://api.github.com/repos/${REPO}/releases/latest`)).json()).tag_name;
    R.ukiNew(latest === pr.release ? 'ok' : 'bad', latest === pr.release ? 'latest release' : `outdated · latest ${esc(latest)}`,
      [['running', link(`${GH}/releases/tag/${pr.release}`, pr.release)], ['latest', link(`${GH}/releases/latest`, latest ?? '?')]]);
  } catch (err) {
    R.ukiNew('warn', 'GitHub unreachable', [['error', esc(err.message)]], { gate: false });
  }
}

async function verifyDz(a) {
  const img = a.att.dangerzone_image;
  const isBound = img?.digest === a.att.image_digest;
  Object.assign(F, { image: `${img?.image}:${img?.tag}`, digest: img?.digest, dzLog: img?.bundle?.Payload?.logIndex, floor: img?.min_log_index });
  R.dzRun(isBound ? 'ok' : 'bad', `${esc(img?.tag)} · ${mono(short(String(img?.digest).slice(7)))}`,
    [['image', esc(img?.image)], ['digest', mono(img?.digest)], ['loaded', 'pulled at boot, accepted only with FPF\'s signature'], ['bound', isBound ? 'in the report data' : 'NOT in the report data']]);
  const s = await verifyImageSignature(img);
  R.dzSig(s.payload.ok && s.signature.ok ? 'ok' : 'bad', 'FPF · key',
    [['key', esc(s.signature.detail.replace('ECDSA P-256 by FPF key ', ''))], ['method', 'cosign, long-lived key on hardware tokens'], ['enforced', 'at boot by the measured policy, and here']]);
  const e = img.bundle.Payload;
  try {
    if (!(s.entry.ok && s.set.ok)) throw new Error(`${s.set.detail}; ${s.entry.detail}`);
    const l = await verifyLiveEntry(img);
    R.dzLog(l.same.ok && l.inclusion.ok && l.checkpoint.ok ? 'ok' : 'bad', `Rekor #${e.logIndex}`,
      [['log', 'rekor.sigstore.dev'], ['time', esc(new Date(e.integratedTime * 1000).toISOString())], ['proof', `inclusion in a signed tree head of size ${esc(l.checkpoint.detail.split('size ').pop())}`], ['entry', link(`https://search.sigstore.dev/?logIndex=${e.logIndex}`, 'search.sigstore.dev')]]);
  } catch (err) {
    const promised = s.entry.ok && s.set.ok;
    R.dzLog(promised ? 'warn' : 'bad', promised ? `Rekor #${e.logIndex} (promise only)` : esc(err.message), [['note', esc(err.message)], ['log', esc(REKOR_URL)]], { gate: !promised });
  }
  const floorOk = e.logIndex >= img.min_log_index;
  R.dzNew(floorOk ? 'ok' : 'bad', floorOk ? `≥ floor #${esc(img.min_log_index)}` : `below floor #${esc(img.min_log_index)}`,
    [['log index', esc(e.logIndex)], ['floor', `${esc(img.min_log_index)}, in the measured policy (no rollback)`]]);
}

function hexdump(b, n = 96) { return hex(b.slice(0, n)).replace(/(.{2})/g, '$1 ').trim() + (b.length > n ? ' …' : ''); }
const kb = (n) => (n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${(n / 1024).toFixed(1)} KB`);

// Step tracker: encrypt → upload → convert → download → decrypt.
function steps() {
  const ol = $('steps');
  ol.hidden = false;
  const li = (k) => ol.querySelector(`[data-step="${k}"]`);
  ol.querySelectorAll('li').forEach((e) => { e.dataset.state = ''; });
  let current = null, timer = null;
  const meta = (k, text) => { li(k).querySelector('.meta').textContent = text; };
  return {
    meta,
    go(k) {
      if (current) li(current).dataset.state = 'done';
      clearInterval(timer);
      current = k;
      li(k).dataset.state = 'active';
      if (k === 'convert') { // the enclave queues and converts; show elapsed time
        const t0 = performance.now();
        timer = setInterval(() => meta('convert', `in the enclave, gVisor · ${((performance.now() - t0) / 1000).toFixed(0)} s`), 500);
      }
    },
    done() { clearInterval(timer); if (current) li(current).dataset.state = 'done'; },
    fail() { clearInterval(timer); if (current) li(current).dataset.state = 'failed'; },
  };
}

// XHR, not fetch: it reports upload and download progress.
function put(url, body, s) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('PUT', url);
    x.responseType = 'arraybuffer';
    x.upload.onprogress = (e) => e.lengthComputable && s.meta('upload', `${kb(e.loaded)} / ${kb(e.total)} · ${Math.round((100 * e.loaded) / e.total)}%`);
    x.upload.onload = () => s.go('convert');
    x.onreadystatechange = () => { if (x.readyState === 2) s.go('download'); }; // headers in: conversion done
    x.onprogress = (e) => s.meta('download', e.lengthComputable ? `${kb(e.loaded)} / ${kb(e.total)} · ${Math.round((100 * e.loaded) / e.total)}%` : kb(e.loaded));
    x.onload = () => (x.status === 200 ? resolve(new Uint8Array(x.response)) : reject(new Error(`enclave refused: ${new TextDecoder().decode(x.response)}`)));
    x.onerror = () => reject(new Error('network error'));
    x.send(body);
  });
}

async function convert(file) {
  if (!session) return; // only after every check passed
  const status = $('status'), drop = $('drop');
  drop.setAttribute('aria-disabled', 'true');
  $('result').innerHTML = '';
  status.textContent = '';
  const s = steps();
  try {
    const name = te.encode(file.name).length <= 255 ? file.name : 'document';
    const doc = new Uint8Array(await file.arrayBuffer());
    s.go('encrypt');
    const reply = await generateKeyPair();
    const nb = te.encode(name);
    const { envelope, enc } = await seal(session.enclavePk, INFO_REQUEST, new Uint8Array(0), cat(reply.publicKey, [nb.length], nb, doc));
    $('traffic').hidden = false;
    $('req-meta').textContent = `PUT /convert → ${kb(envelope.length)} of HPKE ciphertext (your file: ${kb(doc.length)})`;
    $('req-hex').textContent = hexdump(envelope);
    $('resp-meta').textContent = ''; $('resp-hex').textContent = '';
    s.go('upload');
    const t0 = performance.now();
    const body = await put('convert', envelope, s);
    $('resp-meta').textContent = `← ${kb(body.length)} of HPKE ciphertext, sealed to this page's one-time key, after ${((performance.now() - t0) / 1000).toFixed(1)} s`;
    $('resp-hex').textContent = hexdump(body);
    s.go('decrypt');
    const pixels = await open(reply, INFO_RESPONSE, enc, body);
    const pdf = pixelsToPdf(pixels);
    s.meta('decrypt', `${kb(pdf.size)} PDF, pixels only`);
    s.done();
    const url = URL.createObjectURL(pdf);
    const out = name.replace(/\.[^.]+$/, '') + '-safe.pdf';
    $('result').innerHTML = `<p><a class="btn" href="${url}" download="${esc(out)}">Download ${esc(out)}</a></p><div id="preview" aria-label="Preview of the sanitized pages"></div>`;
    // Preview from the pixels themselves (no frame: WEBCAT only allows frame-src blob: with a sandbox).
    const all = pages(pixels), shown = all.slice(0, PREVIEW_PAGES);
    for (const pg of shown) { const c = await pageCanvas(pg); c.setAttribute('role', 'img'); c.setAttribute('aria-label', `page ${all.indexOf(pg) + 1}`); $('preview').append(c); }
    if (all.length > shown.length) $('preview').insertAdjacentHTML('beforeend', `<p class="muted">First ${shown.length} of ${all.length} pages shown; the download has all.</p>`);
  } catch (e) {
    s.fail();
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

function wireExplainer() {
  const dlg = $('explainer');
  const show = async (tab) => {
    for (const t of ['chain', 'raw']) {
      $(`tab-${t}`).setAttribute('aria-selected', String(t === tab));
      $(`pane-${t}`).hidden = t !== tab;
    }
    if (tab === 'raw' && !$('pane-raw').childElementCount && F.att) await renderDecoded(F.att, $('pane-raw'));
  };
  $('explain').onclick = () => {
    if (F.att) renderChain(F, $('pane-chain'));
    else $('pane-chain').innerHTML = '<p class="muted">The attestation has not been fetched yet.</p>';
    dlg.showModal();
    show('chain');
  };
  $('tab-chain').onclick = () => show('chain');
  $('tab-raw').onclick = () => show('raw');
  $('explainer-close').onclick = () => dlg.close();
  dlg.onclick = (e) => { if (e.target === dlg) dlg.close(); }; // click on the backdrop
}

wireDrop();
wireExplainer();
$('badge').onclick = () => $('panel').scrollIntoView({ behavior: 'smooth' });
try {
  const a = await verifyHardware();
  await Promise.all([verifyUki(a), verifyDz(a)]);
  if (critical) session = { enclavePk: a.enclavePk };
} catch (e) {
  failPending(e.message);
}
const badge = $('badge'), drop = $('drop');
if (session) {
  badge.textContent = '✓ Verified'; badge.className = 'ok';
  drop.setAttribute('aria-disabled', 'false');
  drop.textContent = 'Drop a document here, or click to choose (PDF, Office, images…)';
} else {
  badge.textContent = '✗ Not verified'; badge.className = 'bad';
  drop.textContent = 'Verification failed: documents cannot be sent to this server.';
}
