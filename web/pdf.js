// Port of dz-client's pixels_to_pdf: the enclave's pixel stream
//   [2B pages] then per page [2B w][2B h][4B zlib len][zlib(RGB)]  (big-endian, 150 DPI)
// becomes an image-only PDF. The zlib bytes are the FlateDecode stream as-is.
const te = new TextEncoder();

/** The pages of a pixel stream: [{ w, h, zlib }] (zlib = compressed RGB). */
export function pages(data) {
  const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (data.length < 2) throw new Error('pixel stream too short');
  const n = v.getUint16(0);
  if (n < 1 || n > 10000) throw new Error(`bad page count ${n}`);
  const out = [];
  let off = 2;
  for (let p = 0; p < n; p++) {
    if (off + 8 > data.length) throw new Error(`truncated header at page ${p}`);
    const w = v.getUint16(off), h = v.getUint16(off + 2), clen = v.getUint32(off + 4);
    off += 8;
    if (w < 1 || w > 10000 || h < 1 || h > 10000) throw new Error('bad dims');
    if (off + clen > data.length) throw new Error(`truncated pixels at page ${p}`);
    out.push({ w, h, zlib: data.subarray(off, off + clen) });
    off += clen;
  }
  return out;
}

/** Paint one page onto a canvas: inflate the RGB pixels and expand to RGBA. No frames, no PDF viewer. */
export async function pageCanvas({ w, h, zlib }) {
  const rgb = new Uint8Array(await new Response(new Blob([zlib]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer());
  if (rgb.length !== w * h * 3) throw new Error('page size mismatch');
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let i = 0, j = 0; i < rgb.length; i += 3, j += 4) { rgba[j] = rgb[i]; rgba[j + 1] = rgb[i + 1]; rgba[j + 2] = rgb[i + 2]; rgba[j + 3] = 255; }
  const c = document.createElement('canvas');
  c.width = w; c.height = h;
  c.getContext('2d').putImageData(new ImageData(rgba, w, h), 0, 0);
  return c;
}

export function pixelsToPdf(data) {
  const objs = [null, null]; // 1 catalog, 2 pages
  const add = (...parts) => (objs.push(parts), objs.length);
  const kids = [];
  for (const { w, h, zlib } of pages(data)) {
    const pw = (w / 150 * 72).toFixed(2), ph = (h / 150 * 72).toFixed(2);
    const img = add(`<< /Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length ${zlib.length} >>\nstream\n`, zlib, '\nendstream');
    const content = `q ${pw} 0 0 ${ph} 0 0 cm /Im0 Do Q`;
    const cid = add(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
    kids.push(add(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pw} ${ph}] /Resources << /XObject << /Im0 ${img} 0 R >> >> /Contents ${cid} 0 R >>`));
  }
  objs[0] = ['<< /Type /Catalog /Pages 2 0 R >>'];
  objs[1] = [`<< /Type /Pages /Kids [${kids.map((k) => `${k} 0 R`).join(' ')}] /Count ${kids.length} >>`];

  const chunks = [];
  let len = 0;
  const put = (x) => { const b = typeof x === 'string' ? te.encode(x) : x; chunks.push(b); len += b.length; };
  put('%PDF-1.7\n');
  const offsets = [];
  objs.forEach((parts, i) => { offsets.push(len); put(`${i + 1} 0 obj\n`); parts.forEach(put); put('\nendobj\n'); });
  const xref = len;
  put(`xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`);
  offsets.forEach((o) => put(`${String(o).padStart(10, '0')} 00000 n \n`));
  put(`trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`);
  return new Blob(chunks, { type: 'application/pdf' });
}
