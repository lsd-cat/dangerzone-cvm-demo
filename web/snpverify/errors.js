export const ok = (value) => ({ ok: true, value });
/** Internal: thrown inside a stage, converted to a Result at the stage boundary by `stage()`. */
export class Fail extends Error {
    violation;
    constructor(violation) { super(`${violation.code}: ${violation.message}`); this.violation = violation; }
}
export function fail(code, message, field) {
    throw new Fail(field ? { code, message, field } : { code, message });
}
/** Run `fn`; a `Fail` becomes `{ok:false}`, anything else (a bug) propagates. */
export function stage(fn) {
    try {
        return ok(fn());
    }
    catch (e) {
        if (e instanceof Fail)
            return { ok: false, error: e.violation };
        throw e;
    }
}
export async function stageAsync(fn) {
    try {
        return ok(await fn());
    }
    catch (e) {
        if (e instanceof Fail)
            return { ok: false, error: e.violation };
        throw e;
    }
}
