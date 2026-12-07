// Verify the release workflow's Sigstore attestation for a launch measurement.
// The enclave serves the attestation it found on GitHub for its own
// measurement; we trust only the Sigstore roots (via TUF) and this identity.
import { SigstoreVerifier, Identity, GITHUB_OIDC_ISSUER } from './vendor/sigstore-browser.js';
import { hex } from './snpverify/index.js';

export const REPO = 'lsd-cat/dangerzone-cvm-demo';
export const WORKFLOW = `https://github.com/${REPO}/.github/workflows/release.yml@refs/heads/main`;
const PREDICATE = `https://github.com/${REPO}/measurements/v1`;

/** Returns { entry, predicate, logIndex } for `measurement` (48 bytes) or throws. */
export async function verifyProvenance(measurement, bundle) {
  if (!bundle) {
    const res = await fetch('measurement-attestation.json', { cache: 'no-store' });
    if (!res.ok) throw new Error(`the VM has no attestation yet (HTTP ${res.status}); is the release published?`);
    bundle = await res.json();
  }
  const v = new SigstoreVerifier();
  await v.loadSigstoreRootWithTUF();
  const { payloadType, payload } = await v.verifyDsse(bundle, new Identity({ identity: WORKFLOW, issuer: GITHUB_OIDC_ISSUER }));
  if (payloadType !== 'application/vnd.in-toto+json') throw new Error(`unexpected payload type ${payloadType}`);
  const st = JSON.parse(new TextDecoder().decode(payload));
  if (st.predicateType !== PREDICATE) throw new Error(`unexpected predicate ${st.predicateType}`);
  const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', measurement)));
  if (!st.subject.some((s) => s.digest?.sha256 === digest)) throw new Error('attestation does not cover this measurement');
  const entry = st.predicate.measurements.find((m) => m.measurement === hex(measurement));
  if (!entry) throw new Error('measurement missing from the attested table');
  const logIndex = bundle.verificationMaterial?.tlogEntries?.[0]?.logIndex;
  return { entry, predicate: st.predicate, logIndex };
}
