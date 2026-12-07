export const PRODUCTS = {
    Milan: { tcbLayout: 'v0', hwidLength: 64, structVersion: 0, cpuid: [{ family: 0x19, modelMin: 0x00, modelMax: 0x0f }] },
    Genoa: { tcbLayout: 'v0', hwidLength: 64, structVersion: 0, cpuid: [{ family: 0x19, modelMin: 0x10, modelMax: 0x1f }, { family: 0x19, modelMin: 0xa0, modelMax: 0xaf }] }, // Bergamo/Siena
    Turin: { tcbLayout: 'v1', hwidLength: 8, structVersion: 1, cpuid: [{ family: 0x1a, modelMin: 0x00, modelMax: 0x1f }] },
    // Venice: TCB layout v2 and roots pending; reports are rejected.
    Venice: { tcbLayout: 'v2', hwidLength: 8, structVersion: 1, cpuid: [{ family: 0x1a, modelMin: 0x50, modelMax: 0x5f }] },
};
/** Product named by a VCEK productName extension ("Genoa-B2", "Siena", "Turin-B1"). */
export function productFromName(name) {
    const line = name.split('-')[0];
    if (line === 'Siena' || line === 'Bergamo')
        return 'Genoa';
    return Object.prototype.hasOwnProperty.call(PRODUCTS, line) ? line : undefined;
}
export function productFromCpuid(family, model) {
    for (const [p, info] of Object.entries(PRODUCTS)) {
        if (info.cpuid.some(c => c.family === family && model >= c.modelMin && model <= c.modelMax))
            return p;
    }
    return undefined;
}
