// Appraise a running enclave with web/attest.js. Run: node tests/attest-live.mjs http://IP:8080 [measurement]
import { appraise } from '../web/attest.js';
import { hex, toJson } from '../web/snpverify/index.js';
const r = await appraise(process.argv[2], process.argv[3]);
console.log({ variant: r.att.variant, product: r.product, tcb: r.tcb, measurement: hex(r.report.measurement), binding: r.bindingOk, measurementOk: r.measurementOk, vcek: r.vcekUrl });
console.log(r.result.ok ? 'APPRAISAL OK' : JSON.stringify(toJson(r.result.violations ?? r.result), null, 1));
