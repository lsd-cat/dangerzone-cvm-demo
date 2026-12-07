// snpverify: AMD SEV-SNP attestation report verification.
//
//   const verifier = new SnpVerifier();                     // WebCrypto, embedded AMD roots
//   const result = await verifier.appraise({ evidence: report, endorsements: { vcek, crl }, now, policy: { measurement: [m], reportData: { kind: 'prefix', value: nonce } } });
//   if (result.ok) use(result.attestationResult) else show(result.violations)
//
// Inputs: Evidence (report bytes), Endorsements (AMD certificates, optional CRL), appraisal time, appraisal policy. No network, no clock. See SPEC.md.
import { stage } from "./errors.js";
import { parseReport } from "./report.js";
import { verifyChain, checkEndorsementSizes } from "./chain.js";
import { bindEndorsement, verifyReportSignature } from "./bind.js";
import { checkResolvedAppraisalPolicy, resolveAppraisalPolicy } from "./policy.js";
import { buildAttestationResult } from "./attestation-result.js";
import { webCrypto } from "./crypto.js";
import { copy } from "./bytes.js";
export { parseReport, REPORT_SIZE, } from "./report.js";
export { resolveAppraisalPolicy, checkAppraisalPolicy } from "./policy.js";
export { appraisalPolicyFromJson, appraisalPolicyToJson } from "./policy-json.js";
export { baseVcekAppraisalPolicy, baseVlekAppraisalPolicy } from "./base-policies.js";
export { PRODUCTS, productFromName, productFromCpuid } from "./products.js";
export { verifyChain } from "./chain.js";
export { bindEndorsement, verifyReportSignature } from "./bind.js";
export { parseCertificate, parseCrl } from "./der.js";
export { embeddedRoots } from "./roots.js";
export { webCrypto } from "./crypto.js";
export { toJson } from "./attestation-result.js";
export { hex, fromHex, fromBase64, pemToDer, equal } from "./bytes.js";
export class SnpVerifier {
    crypto;
    trustedArks;
    constructor(options = {}) {
        this.crypto = options.crypto ?? webCrypto;
        this.trustedArks = options.trustedArks?.map(copy);
    }
    verifyChain(input) { return verifyChain(input, this.trustedArks, this.crypto); }
    verifyReportSignature(report, chain) { return verifyReportSignature(report, chain.leaf, this.crypto); }
    async appraise(input) {
        const resolved = resolveAppraisalPolicy(input.policy);
        if ('code' in resolved)
            return { ok: false, stage: 'policy', violations: [resolved] };
        // Parse the report (it checks its length before copying), check endorsement sizes, then copy every input before any await.
        const parsed = parseReport(input.evidence);
        if (!parsed.ok)
            return { ok: false, stage: 'parse', violations: [parsed.error] };
        const report = parsed.value;
        const e = input.endorsements;
        const sized = stage(() => checkEndorsementSizes({ leaf: e.vcek, intermediate: e.ask, root: e.ark, crl: e.crl }));
        if (!sized.ok)
            return { ok: false, stage: 'chain', violations: [sized.error] };
        const endorsements = {
            vcek: copy(e.vcek),
            ask: e.ask && copy(e.ask), ark: e.ark && copy(e.ark),
            crl: e.crl && copy(e.crl), now: input.now,
        };
        const chain = await this.verifyChain({ leaf: endorsements.vcek, intermediate: endorsements.ask, root: endorsements.ark, crl: endorsements.crl, now: endorsements.now });
        if (!chain.ok)
            return { ok: false, stage: 'chain', violations: [chain.error], partial: { report } };
        const bound = bindEndorsement(report, chain.value.leaf);
        if (!bound.ok)
            return { ok: false, stage: 'bind', violations: [bound.error], partial: { report, chain: chain.value } };
        const sig = await this.verifyReportSignature(report, chain.value);
        if (!sig.ok)
            return { ok: false, stage: 'signature', violations: [sig.error], partial: { report, chain: chain.value, tcb: bound.value } };
        const leafFingerprint = await this.crypto.sha256(chain.value.leaf.cert.der);
        const violations = checkResolvedAppraisalPolicy(report, chain.value.leaf, { tcb: bound.value, crlPresent: chain.value.crl !== undefined, leafFingerprint }, resolved);
        if (violations.length)
            return { ok: false, stage: 'policy', violations, partial: { report, chain: chain.value, tcb: bound.value } };
        return { ok: true, attestationResult: await buildAttestationResult(report, chain.value, bound.value, resolved, endorsements.now, this.crypto) };
    }
}
