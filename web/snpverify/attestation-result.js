// The result record (SPEC §6) and its JSON projection.
import { hex } from "./bytes.js";
export async function buildAttestationResult(report, chain, tcb, policy, now, crypto) {
    const sum = async (c) => ({ sha256: await crypto.sha256(c.der), serial: c.serial, subjectCn: c.subjectCN, notBefore: c.notBefore, notAfter: c.notAfter });
    const ek = chain.leaf;
    return {
        identity: { chipId: report.chipId, reportId: report.reportId, reportIdMa: report.reportIdMa, measurement: report.measurement, hostData: report.hostData, reportData: report.reportData,
            familyId: report.familyId, imageId: report.imageId, guestSvn: report.guestSvn, vmpl: report.vmpl },
        platform: { product: ek.product, productName: ek.productName, cpuid: report.cpuid, guestPolicy: report.policy, platformInfo: report.platformInfo, tcb,
            firmware: { current: report.currentVersion, committed: report.committedVersion },
            mitVectors: report.launchMitVector !== undefined ? { launch: report.launchMitVector, current: report.currentMitVector } : undefined,
            signer: report.signerInfo, idKeyDigest: report.idKeyDigest, authorKeyDigest: report.authorKeyDigest },
        evidence: { reportVersion: report.version, reportSha256: await crypto.sha256(report.raw), signature: report.signature },
        endorsements: {
            endorsementKey: { ...(await sum(ek.cert)), kind: ek.kind, hwid: ek.hwid, cspId: ek.cspId, tcb: ek.tcb },
            ask: await sum(chain.intermediate), ark: await sum(chain.root), crl: chain.crl
        },
        appraisalPolicy: policy,
        appraisedAt: now,
    };
}
/** JSON-safe projection: bytes as lowercase hex, bigints as decimal strings. Same shape in the Kotlin port. */
export function toJson(value) {
    if (value instanceof Uint8Array)
        return hex(value);
    if (typeof value === 'bigint')
        return value.toString();
    if (Array.isArray(value))
        return value.map(toJson);
    if (value && typeof value === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(value))
            if (v !== undefined)
                out[k] = toJson(v);
        return out;
    }
    return value;
}
