// Screenshot the page once verification settles. Run from snpverify/ts (has playwright):
// node /path/to/tests/screenshot.mjs URL out.png
import { chromium } from 'playwright';
const [url, out] = process.argv.slice(2);
const b = await chromium.launch();
const p = await b.newPage({ viewport: { width: 1400, height: 1000 } });
p.on('console', (m) => console.log('console:', m.text()));
p.on('pageerror', (e) => console.log('pageerror:', e.message));
await p.goto(url);
await p.waitForFunction(() => !document.getElementById('badge').textContent.includes('Verifying'), null, { timeout: 60000 }).catch(() => console.log('timeout waiting for badge'));
await p.waitForTimeout(4000);
await p.screenshot({ path: out, fullPage: true });
console.log('badge:', await p.textContent('#badge'));
await b.close();
