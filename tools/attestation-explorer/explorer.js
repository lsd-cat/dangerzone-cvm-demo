// Local attestation explorer: the decoder from the page (web/explain.js), full screen.
import { renderDecoded } from '/explain.js';

const a = await (await fetch('/attestation', { cache: 'no-store' })).json();
await renderDecoded(a, document.getElementById('rows'));
document.getElementById('src').textContent = `${a.protocol} · fetched ${new Date().toISOString()}`;
