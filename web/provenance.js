// Verify the release workflow's Sigstore attestation for a launch measurement.
// The enclave includes the attestation it found on GitHub for its own
// measurement in /attestation (build_provenance); we trust only the Sigstore
// roots (via TUF) and this workflow identity.
import { SigstoreVerifier, Identity, GITHUB_OIDC_ISSUER } from './vendor/sigstore-browser.js';
import { hex } from './snpverify/index.js';

export const REPO = 'lsd-cat/dangerzone-cvm-demo';
export const WORKFLOW = `https://github.com/${REPO}/.github/workflows/release.yml@refs/heads/main`;
const PREDICATE = `https://github.com/${REPO}/measurements/v1`;

/** Returns { entry, predicate, logIndex } for `measurement` (48 bytes) or throws. */
export async function verifyProvenance(measurement, bundle) {
  if (!bundle) throw new Error('the VM has not fetched its build attestation yet; is the release published?');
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
  // verifyDsse checked the entry's Merkle proof and signed checkpoint; report where it is.
  const t = bundle.verificationMaterial.tlogEntries[0];
  const log = {
    index: t.logIndex,
    origin: t.inclusionProof?.checkpoint?.envelope?.split('\n')[0] ?? 'Rekor',
    treeSize: t.inclusionProof?.treeSize,
    time: t.integratedTime ? new Date(Number(t.integratedTime) * 1000).toISOString() : null,
  };
  return { entry, predicate: st.predicate, log };
}
