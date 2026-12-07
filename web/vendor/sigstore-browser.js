var __defProp = Object.defineProperty;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};

// node_modules/@freedomofpress/crypto-browser/dist/asn1/error.js
var ASN1ParseError, ASN1TypeError;
var init_error = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/error.js"() {
    ASN1ParseError = class extends Error {
    };
    ASN1TypeError = class extends Error {
    };
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/asn1/length.js
function decodeLength(stream) {
  const buf = stream.getUint8();
  if ((buf & 128) === 0) {
    return buf;
  }
  const byteCount = buf & 127;
  if (byteCount > 6) {
    throw new ASN1ParseError("length exceeds 6 byte limit");
  }
  let len = 0;
  for (let i = 0; i < byteCount; i++) {
    const byte = stream.getUint8();
    if (i === 0 && byte === 0) {
      throw new ASN1ParseError("non-minimal length encoding");
    }
    len = len * 256 + byte;
  }
  if (byteCount === 1 && len < 128) {
    throw new ASN1ParseError("non-minimal length encoding");
  }
  if (len === 0) {
    throw new ASN1ParseError("indefinite length encoding not supported");
  }
  return len;
}
function encodeLength(len) {
  if (len < 128) {
    return new Uint8Array([len]);
  }
  let val = BigInt(len);
  const bytes = [];
  while (val > 0n) {
    bytes.unshift(Number(val & 255n));
    val = val >> 8n;
  }
  return new Uint8Array([128 | bytes.length, ...bytes]);
}
var init_length = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/length.js"() {
    init_error();
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/stream.js
var StreamError, ByteStream;
var init_stream = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/stream.js"() {
    StreamError = class extends Error {
    };
    ByteStream = class _ByteStream {
      constructor(buffer) {
        this.start = 0;
        this.view = buffer ?? new Uint8Array(0);
      }
      get buffer() {
        return this.view.subarray(0, this.start);
      }
      get length() {
        return this.view.byteLength;
      }
      get position() {
        return this.start;
      }
      seek(position) {
        this.start = position;
      }
      slice(start, len) {
        const end = start + len;
        if (end > this.length) {
          throw new StreamError("request past end of buffer");
        }
        return this.view.subarray(start, end);
      }
      appendChar(char) {
        this.ensureCapacity(1);
        this.view[this.start] = char;
        this.start += 1;
      }
      appendUint16(num) {
        this.ensureCapacity(2);
        const value = new Uint16Array([num]);
        const view = new Uint8Array(value.buffer);
        this.view[this.start] = view[1];
        this.view[this.start + 1] = view[0];
        this.start += 2;
      }
      appendUint24(num) {
        this.ensureCapacity(3);
        const value = new Uint32Array([num]);
        const view = new Uint8Array(value.buffer);
        this.view[this.start] = view[2];
        this.view[this.start + 1] = view[1];
        this.view[this.start + 2] = view[0];
        this.start += 3;
      }
      appendView(view) {
        this.ensureCapacity(view.length);
        this.view.set(view, this.start);
        this.start += view.length;
      }
      getBlock(size) {
        if (size <= 0) {
          return new Uint8Array(0);
        }
        if (this.start + size > this.view.length) {
          throw new Error("request past end of buffer");
        }
        const result = this.view.subarray(this.start, this.start + size);
        this.start += size;
        return result;
      }
      getUint8() {
        return this.getBlock(1)[0];
      }
      getUint16() {
        const block = this.getBlock(2);
        return block[0] << 8 | block[1];
      }
      ensureCapacity(size) {
        if (this.start + size > this.view.byteLength) {
          const blockSize = _ByteStream.BLOCK_SIZE + (size > _ByteStream.BLOCK_SIZE ? size : 0);
          this.realloc(this.view.byteLength + blockSize);
        }
      }
      realloc(size) {
        const newView = new Uint8Array(size);
        newView.set(this.view);
        this.view = newView;
      }
    };
    ByteStream.BLOCK_SIZE = 1024;
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/encoding.js
function base64ToUint8Array(base64) {
  const binaryString = atob(base64);
  const length = binaryString.length;
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}
function Uint8ArrayToBase64(uint8Array) {
  let binaryString = "";
  for (let i = 0; i < uint8Array.length; i++) {
    binaryString += String.fromCharCode(uint8Array[i]);
  }
  return btoa(binaryString);
}
function hexToUint8Array(hex) {
  if (!/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Hex string contains invalid characters");
  }
  if (hex.length % 2 !== 0) {
    throw new Error("Hex string must have an even length");
  }
  const length = hex.length / 2;
  const uint8Array = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    uint8Array[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return uint8Array;
}
function Uint8ArrayToHex(data) {
  let hexString = "";
  for (let i = 0; i < data.length; i++) {
    let hex = data[i].toString(16);
    if (hex.length === 1) {
      hex = "0" + hex;
    }
    hexString += hex;
  }
  return hexString;
}
function stringToUint8Array(str) {
  const encoder = new TextEncoder();
  return encoder.encode(str);
}
function Uint8ArrayToString(uint8Array) {
  const decoder = new TextDecoder("utf-8");
  return decoder.decode(uint8Array);
}
function readBigInt64BE(uint8Array, offset) {
  if (offset === void 0) {
    offset = 0;
  }
  const hex = Uint8ArrayToHex(uint8Array.slice(offset, offset + 8));
  return BigInt(`0x${hex}`);
}
function base64Decode(str) {
  return Uint8ArrayToString(base64ToUint8Array(str));
}
function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function uint8ArrayEqual(a, b) {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let result = 0;
  for (let i = 0; i < a.byteLength; i++) {
    result |= a[i] ^ b[i];
  }
  return result === 0;
}
var init_encoding = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/encoding.js"() {
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/asn1/parse.js
function parseInteger(buf) {
  const end = buf.length;
  if (end === 0 || end > 1 && (buf[0] === 0 && buf[1] < 128 || buf[0] === 255 && buf[1] >= 128)) {
    throw new Error("non-minimal integer encoding");
  }
  let n = BigInt(buf[0] > 127 ? buf[0] - 256 : buf[0]);
  for (let i = 1; i < end; ++i) {
    n = n * 256n + BigInt(buf[i]);
  }
  return n;
}
function parseStringASCII(buf) {
  return Uint8ArrayToString(buf);
}
function parseTime(buf, shortYear) {
  const timeStr = parseStringASCII(buf);
  const m = shortYear ? RE_TIME_SHORT_YEAR.exec(timeStr) : RE_TIME_LONG_YEAR.exec(timeStr);
  if (!m) {
    throw new Error("invalid time");
  }
  if (shortYear) {
    let year = Number(m[1]);
    year += year >= 50 ? 1900 : 2e3;
    m[1] = year.toString();
  }
  return /* @__PURE__ */ new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
}
function parseOID(buf) {
  let pos = 0;
  const end = buf.length;
  let n = buf[pos++];
  const first = Math.floor(n / 40);
  const second = n % 40;
  let oid = `${first}.${second}`;
  let val = 0;
  for (; pos < end; ++pos) {
    n = buf[pos];
    val = (val << 7) + (n & 127);
    if ((n & 128) === 0) {
      oid += `.${val}`;
      val = 0;
    }
  }
  return oid;
}
function parseBoolean(buf) {
  if (buf.length !== 1 || buf[0] !== 0 && buf[0] !== 255) {
    throw new Error("invalid boolean encoding");
  }
  return buf[0] === 255;
}
function parseBitString(buf) {
  const unused = buf[0];
  const start = 1;
  const end = buf.length;
  const bits = [];
  for (let i = start; i < end; ++i) {
    const byte = buf[i];
    const skip = i === end - 1 ? unused : 0;
    for (let j = 7; j >= skip; --j) {
      bits.push(byte >> j & 1);
    }
  }
  return bits;
}
var RE_TIME_SHORT_YEAR, RE_TIME_LONG_YEAR;
var init_parse = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/parse.js"() {
    init_encoding();
    RE_TIME_SHORT_YEAR = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d{3})?Z$/;
    RE_TIME_LONG_YEAR = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d{3})?Z$/;
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/asn1/tag.js
var UNIVERSAL_TAG, TAG_CLASS, ASN1Tag;
var init_tag = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/tag.js"() {
    init_error();
    UNIVERSAL_TAG = {
      BOOLEAN: 1,
      INTEGER: 2,
      BIT_STRING: 3,
      OCTET_STRING: 4,
      OBJECT_IDENTIFIER: 6,
      SEQUENCE: 16,
      SET: 17,
      PRINTABLE_STRING: 19,
      UTC_TIME: 23,
      GENERALIZED_TIME: 24
    };
    TAG_CLASS = {
      UNIVERSAL: 0,
      APPLICATION: 1,
      CONTEXT_SPECIFIC: 2,
      PRIVATE: 3
    };
    ASN1Tag = class {
      constructor(enc) {
        this.number = enc & 31;
        this.constructed = (enc & 32) === 32;
        this.class = enc >> 6;
        if (this.number === 31) {
          throw new ASN1ParseError("long form tags not supported");
        }
        if (this.class === TAG_CLASS.UNIVERSAL && this.number === 0) {
          throw new ASN1ParseError("unsupported tag 0x00");
        }
      }
      isUniversal() {
        return this.class === TAG_CLASS.UNIVERSAL;
      }
      isContextSpecific(num) {
        const res = this.class === TAG_CLASS.CONTEXT_SPECIFIC;
        return num !== void 0 ? res && this.number === num : res;
      }
      isBoolean() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.BOOLEAN;
      }
      isInteger() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.INTEGER;
      }
      isBitString() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.BIT_STRING;
      }
      isOctetString() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.OCTET_STRING;
      }
      isOID() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.OBJECT_IDENTIFIER;
      }
      isUTCTime() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.UTC_TIME;
      }
      isGeneralizedTime() {
        return this.isUniversal() && this.number === UNIVERSAL_TAG.GENERALIZED_TIME;
      }
      toDER() {
        return this.number | (this.constructed ? 32 : 0) | this.class << 6;
      }
    };
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/asn1/obj.js
function parseStream(stream, depth) {
  if (depth > MAX_DEPTH) {
    throw new ASN1ParseError("nesting too deep");
  }
  const tag = new ASN1Tag(stream.getUint8());
  const len = decodeLength(stream);
  const value = stream.slice(stream.position, len);
  const start = stream.position;
  let subs = [];
  if (tag.constructed) {
    subs = collectSubs(stream, len, depth + 1);
  } else if (tag.isOctetString()) {
    try {
      subs = collectSubs(stream, len, depth + 1);
    } catch {
    }
  }
  if (subs.length === 0) {
    stream.seek(start + len);
  }
  return new ASN1Obj(tag, value, subs);
}
function collectSubs(stream, len, depth) {
  const end = stream.position + len;
  if (end > stream.length) {
    throw new ASN1ParseError("invalid length");
  }
  const subs = [];
  while (stream.position < end) {
    subs.push(parseStream(stream, depth));
  }
  if (stream.position !== end) {
    throw new ASN1ParseError("invalid length");
  }
  return subs;
}
var ASN1Obj, MAX_DEPTH;
var init_obj = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/obj.js"() {
    init_stream();
    init_error();
    init_length();
    init_parse();
    init_tag();
    ASN1Obj = class {
      constructor(tag, value, subs) {
        this.tag = tag;
        this.value = value;
        this.subs = subs;
      }
      // Constructs an ASN.1 object from DER-encoded bytes. The whole buffer must be one object.
      static parseBuffer(buf) {
        const stream = new ByteStream(buf);
        const obj = parseStream(stream, 0);
        if (stream.position !== buf.length) {
          throw new ASN1ParseError("trailing bytes after ASN.1 object");
        }
        return obj;
      }
      toDER() {
        const valueStream = new ByteStream();
        if (this.subs.length > 0) {
          for (const sub of this.subs) {
            valueStream.appendView(sub.toDER());
          }
        } else {
          valueStream.appendView(this.value);
        }
        const value = valueStream.buffer;
        const obj = new ByteStream();
        obj.appendChar(this.tag.toDER());
        obj.appendView(encodeLength(value.length));
        obj.appendView(value);
        return obj.buffer;
      }
      /////////////////////////////////////////////////////////////////////////////
      // Convenience methods for parsing ASN.1 primitives into JS types
      // Returns the ASN.1 object's value as a boolean. Throws an error if the
      // object is not a boolean.
      toBoolean() {
        if (!this.tag.isBoolean()) {
          throw new ASN1TypeError("not a boolean");
        }
        return parseBoolean(this.value);
      }
      // Returns the ASN.1 object's value as a BigInt. Throws an error if the
      // object is not an integer.
      toInteger() {
        if (!this.tag.isInteger()) {
          throw new ASN1TypeError("not an integer");
        }
        return parseInteger(this.value);
      }
      // Returns the ASN.1 object's value as an OID string. Throws an error if the
      // object is not an OID.
      toOID() {
        if (!this.tag.isOID()) {
          throw new ASN1TypeError("not an OID");
        }
        return parseOID(this.value);
      }
      // Returns the ASN.1 object's value as a Date. Throws an error if the object
      // is not either a UTCTime or a GeneralizedTime.
      toDate() {
        switch (true) {
          case this.tag.isUTCTime():
            return parseTime(this.value, true);
          case this.tag.isGeneralizedTime():
            return parseTime(this.value, false);
          default:
            throw new ASN1TypeError("not a date");
        }
      }
      // Returns the ASN.1 object's value as a number[] where each number is the
      // value of a bit in the bit string. Throws an error if the object is not a
      // bit string.
      toBitString() {
        if (!this.tag.isBitString()) {
          throw new ASN1TypeError("not a bit string");
        }
        return parseBitString(this.value);
      }
    };
    MAX_DEPTH = 32;
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/canonicalize.js
function canonicalizeStringOLPC(string) {
  const escapedString = string.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return '"' + escapedString + '"';
}
function compareCodePoints(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const codePointA = a.codePointAt(i);
    const codePointB = b.codePointAt(j);
    if (codePointA !== codePointB) {
      return codePointA - codePointB;
    }
    i += codePointA > 65535 ? 2 : 1;
    j += codePointB > 65535 ? 2 : 1;
  }
  return a.length - i - (b.length - j);
}
function canonicalizeOLPC(object) {
  const buffer = [];
  if (typeof object === "string") {
    buffer.push(canonicalizeStringOLPC(object));
  } else if (typeof object === "boolean") {
    buffer.push(JSON.stringify(object));
  } else if (Number.isSafeInteger(object)) {
    buffer.push(JSON.stringify(object));
  } else if (object === null) {
    buffer.push(JSON.stringify(object));
  } else if (Array.isArray(object)) {
    buffer.push(LEFT_SQUARE_BRACKET);
    let first = true;
    for (const element of object) {
      if (!first) {
        buffer.push(COMMA);
      }
      first = false;
      buffer.push(canonicalizeOLPC(element));
    }
    buffer.push(RIGHT_SQUARE_BRACKET);
  } else if (typeof object === "object") {
    const record = object;
    buffer.push(LEFT_CURLY_BRACKET);
    let first = true;
    for (const property of Object.keys(record).sort(compareCodePoints)) {
      if (!first) {
        buffer.push(COMMA);
      }
      first = false;
      buffer.push(canonicalizeStringOLPC(property));
      buffer.push(COLON);
      buffer.push(canonicalizeOLPC(record[property]));
    }
    buffer.push(RIGHT_CURLY_BRACKET);
  } else {
    throw new TypeError("cannot encode " + String(object));
  }
  return buffer.join("");
}
function canonicalizeJCS(object) {
  const buffer = [];
  if (typeof object === "string") {
    buffer.push(JSON.stringify(object));
  } else if (typeof object === "boolean") {
    buffer.push(JSON.stringify(object));
  } else if (typeof object === "number" && Number.isFinite(object)) {
    buffer.push(JSON.stringify(object));
  } else if (object === null) {
    buffer.push(JSON.stringify(object));
  } else if (Array.isArray(object)) {
    buffer.push(LEFT_SQUARE_BRACKET);
    let first = true;
    for (const element of object) {
      if (!first) {
        buffer.push(COMMA);
      }
      first = false;
      buffer.push(canonicalizeJCS(element));
    }
    buffer.push(RIGHT_SQUARE_BRACKET);
  } else if (typeof object === "object") {
    const record = object;
    buffer.push(LEFT_CURLY_BRACKET);
    let first = true;
    for (const property of Object.keys(record).sort()) {
      if (!first) {
        buffer.push(COMMA);
      }
      first = false;
      buffer.push(JSON.stringify(property));
      buffer.push(COLON);
      buffer.push(canonicalizeJCS(record[property]));
    }
    buffer.push(RIGHT_CURLY_BRACKET);
  } else {
    throw new TypeError("cannot encode " + String(object));
  }
  return buffer.join("");
}
var COMMA, COLON, LEFT_SQUARE_BRACKET, RIGHT_SQUARE_BRACKET, LEFT_CURLY_BRACKET, RIGHT_CURLY_BRACKET;
var init_canonicalize = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/canonicalize.js"() {
    COMMA = ",";
    COLON = ":";
    LEFT_SQUARE_BRACKET = "[";
    RIGHT_SQUARE_BRACKET = "]";
    LEFT_CURLY_BRACKET = "{";
    RIGHT_CURLY_BRACKET = "}";
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/asn1/index.js
var init_asn1 = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/asn1/index.js"() {
    init_obj();
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/interfaces.js
var KeyTypes, EcdsaTypes, HashAlgorithms, RsaAlgorithms, RsaSchemes;
var init_interfaces = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/interfaces.js"() {
    (function(KeyTypes2) {
      KeyTypes2["Ecdsa"] = "ECDSA";
      KeyTypes2["Ed25519"] = "Ed25519";
      KeyTypes2["RSA"] = "RSA";
    })(KeyTypes || (KeyTypes = {}));
    (function(EcdsaTypes2) {
      EcdsaTypes2["P256"] = "P-256";
      EcdsaTypes2["P384"] = "P-384";
      EcdsaTypes2["P521"] = "P-521";
    })(EcdsaTypes || (EcdsaTypes = {}));
    (function(HashAlgorithms2) {
      HashAlgorithms2["SHA256"] = "SHA-256";
      HashAlgorithms2["SHA384"] = "SHA-384";
      HashAlgorithms2["SHA512"] = "SHA-512";
    })(HashAlgorithms || (HashAlgorithms = {}));
    (function(RsaAlgorithms2) {
      RsaAlgorithms2["PKCS1v15"] = "RSASSA-PKCS1-v1_5";
      RsaAlgorithms2["PSS"] = "RSA-PSS";
    })(RsaAlgorithms || (RsaAlgorithms = {}));
    (function(RsaSchemes2) {
      RsaSchemes2["PKCS1"] = "PKCS1";
      RsaSchemes2["RSAPKCS1"] = "RSAPKCS1";
    })(RsaSchemes || (RsaSchemes = {}));
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/pem.js
function toDER(certificate) {
  let der = "";
  certificate.split("\n").forEach((line) => {
    if (line.match(PEM_HEADER) || line.match(PEM_FOOTER)) {
      return;
    }
    der += line;
  });
  return base64ToUint8Array(der);
}
var PEM_HEADER, PEM_FOOTER;
var init_pem = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/pem.js"() {
    init_encoding();
    PEM_HEADER = /-----BEGIN (.*)-----/;
    PEM_FOOTER = /-----END (.*)-----/;
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/crypto.js
function getSubtle() {
  if (!subtlePromise) {
    subtlePromise = Promise.resolve(crypto.subtle);
  }
  return subtlePromise;
}
async function digest(algorithm, data) {
  const subtle = await getSubtle();
  return new Uint8Array(await subtle.digest(algorithm, data));
}
function pkcs1ToSpki(pkcs1Bytes) {
  const algorithmIdentifier = new Uint8Array([
    48,
    13,
    6,
    9,
    42,
    134,
    72,
    134,
    247,
    13,
    1,
    1,
    1,
    5,
    0
  ]);
  const bitStringLength = pkcs1Bytes.length + 1;
  const totalContentLength = algorithmIdentifier.length + 1 + lengthBytes(bitStringLength).length + bitStringLength;
  const result = new Uint8Array(1 + lengthBytes(totalContentLength).length + totalContentLength);
  let offset = 0;
  result[offset++] = 48;
  const totalLengthBytes = lengthBytes(totalContentLength);
  result.set(totalLengthBytes, offset);
  offset += totalLengthBytes.length;
  result.set(algorithmIdentifier, offset);
  offset += algorithmIdentifier.length;
  result[offset++] = 3;
  const bitStringLengthBytes = lengthBytes(bitStringLength);
  result.set(bitStringLengthBytes, offset);
  offset += bitStringLengthBytes.length;
  result[offset++] = 0;
  result.set(pkcs1Bytes, offset);
  return result;
}
function lengthBytes(length) {
  if (length < 128) {
    return new Uint8Array([length]);
  } else if (length < 256) {
    return new Uint8Array([129, length]);
  } else {
    return new Uint8Array([130, length >> 8 & 255, length & 255]);
  }
}
async function importKey(keytype, scheme, key) {
  class importParams {
    constructor() {
      this.format = "spki";
      this.keyData = new Uint8Array(0);
      this.algorithm = { name: KeyTypes.Ecdsa };
      this.extractable = true;
      this.usage = ["verify"];
    }
  }
  const params = new importParams();
  if (key.includes("BEGIN")) {
    params.format = "spki";
    params.keyData = toDER(key);
  } else if (/^[0-9A-Fa-f]+$/.test(key)) {
    params.format = "raw";
    params.keyData = hexToUint8Array(key);
  } else {
    params.format = "spki";
    const keyBytes = base64ToUint8Array(key);
    if (keytype.toLowerCase().includes("pkcs1") && keyBytes[0] === 48 && keyBytes[1] === 130 && keyBytes[4] === 2 && keyBytes[5] === 130) {
      params.keyData = pkcs1ToSpki(keyBytes);
    } else {
      params.keyData = keyBytes;
    }
  }
  if (keytype.toLowerCase().includes("ecdsa")) {
    if (scheme.includes("256")) {
      params.algorithm = { name: KeyTypes.Ecdsa, namedCurve: EcdsaTypes.P256 };
    } else if (scheme.includes("384")) {
      params.algorithm = { name: KeyTypes.Ecdsa, namedCurve: EcdsaTypes.P384 };
    } else if (scheme.includes("521")) {
      params.algorithm = { name: KeyTypes.Ecdsa, namedCurve: EcdsaTypes.P521 };
    } else {
      throw new Error("Cannot determine ECDSA key size.");
    }
  } else if (keytype.toLowerCase().includes("ed25519")) {
    params.algorithm = { name: KeyTypes.Ed25519 };
  } else if (keytype.toLowerCase().includes("rsa") || keytype.toLowerCase().includes("pkcs1")) {
    let hashName = HashAlgorithms.SHA256;
    const normalizedScheme = scheme.toUpperCase().replace(/[-_]/g, "");
    if (normalizedScheme.includes("SHA256") || normalizedScheme.includes("256")) {
      hashName = HashAlgorithms.SHA256;
    } else if (normalizedScheme.includes("SHA384") || normalizedScheme.includes("384")) {
      hashName = HashAlgorithms.SHA384;
    } else if (normalizedScheme.includes("SHA512") || normalizedScheme.includes("512")) {
      hashName = HashAlgorithms.SHA512;
    }
    if (normalizedScheme.includes(RsaSchemes.PKCS1) || normalizedScheme.includes(RsaSchemes.RSAPKCS1)) {
      params.algorithm = {
        name: RsaAlgorithms.PKCS1v15,
        hash: { name: hashName }
      };
    } else {
      params.algorithm = {
        name: RsaAlgorithms.PSS,
        hash: { name: hashName }
      };
    }
  } else {
    throw new Error(`Unsupported ${keytype}`);
  }
  const subtle = await getSubtle();
  return await subtle.importKey(params.format, params.keyData, params.algorithm, params.extractable, params.usage);
}
async function verifySignature(key, signed, sig, hash = "sha256") {
  const subtle = await getSubtle();
  const options = {
    name: key.algorithm.name
  };
  if (key.algorithm.name === KeyTypes.Ecdsa) {
    const namedCurve = key.algorithm.namedCurve;
    let sig_size = 32;
    if (namedCurve === EcdsaTypes.P256) {
      sig_size = 32;
    } else if (namedCurve === EcdsaTypes.P384) {
      sig_size = 48;
    } else if (namedCurve === EcdsaTypes.P521) {
      sig_size = 66;
    }
    options.hash = { name: "" };
    if (hash.includes("256")) {
      options.hash.name = HashAlgorithms.SHA256;
    } else if (hash.includes("384")) {
      options.hash.name = HashAlgorithms.SHA384;
    } else if (hash.includes("512")) {
      options.hash.name = HashAlgorithms.SHA512;
    } else {
      throw new Error("Cannot determine hashing algorithm;");
    }
    let raw_signature;
    try {
      const asn1_sig = ASN1Obj.parseBuffer(sig);
      if (asn1_sig.subs.length !== 2) {
        return false;
      }
      const r = asn1_sig.subs[0].toInteger();
      const s = asn1_sig.subs[1].toInteger();
      const limit = 1n << BigInt(sig_size * 8);
      if (r <= 0n || s <= 0n || r >= limit || s >= limit) {
        return false;
      }
      raw_signature = new Uint8Array(sig_size * 2);
      raw_signature.set(hexToUint8Array(r.toString(16).padStart(sig_size * 2, "0")), 0);
      raw_signature.set(hexToUint8Array(s.toString(16).padStart(sig_size * 2, "0")), sig_size);
    } catch {
      return false;
    }
    return await subtle.verify(options, key, raw_signature, signed);
  } else if (key.algorithm.name === KeyTypes.Ed25519) {
    return await subtle.verify({ name: key.algorithm.name }, key, sig, signed);
  } else if (key.algorithm.name === RsaAlgorithms.PSS) {
    const hashAlg = key.algorithm.hash.name;
    const saltLength = hashAlg === HashAlgorithms.SHA256 ? 32 : hashAlg === HashAlgorithms.SHA384 ? 48 : hashAlg === HashAlgorithms.SHA512 ? 64 : 32;
    return await subtle.verify({
      name: RsaAlgorithms.PSS,
      saltLength
    }, key, sig, signed);
  } else if (key.algorithm.name === RsaAlgorithms.PKCS1v15) {
    return await subtle.verify({ name: key.algorithm.name }, key, sig, signed);
  } else {
    throw new Error("Unsupported key type!");
  }
}
var subtlePromise, sha256;
var init_crypto = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/crypto.js"() {
    init_asn1();
    init_encoding();
    init_interfaces();
    init_pem();
    subtlePromise = null;
    sha256 = (data) => digest(HashAlgorithms.SHA256, data);
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/merkle.js
function decompose(index, size) {
  const inner = bitLength(Number(BigInt(index) ^ BigInt(size - 1)));
  return { inner, border: popCount(Math.floor(index / 2 ** inner)) };
}
async function verifyInclusionProof(leafHash, index, size, root, proof) {
  if (!isIndex(index) || !isIndex(size) || index >= size || leafHash.length !== 32) {
    return false;
  }
  const { inner, border } = decompose(index, size);
  if (proof.length !== inner + border)
    return false;
  let hash = leafHash;
  for (let i = 0; i < inner; i++) {
    const sibling = proof[i];
    hash = Math.floor(index / 2 ** i) % 2 === 1 ? await hashChildren(sibling, hash) : await hashChildren(hash, sibling);
  }
  for (const sibling of proof.slice(inner)) {
    hash = await hashChildren(sibling, hash);
  }
  return uint8ArrayEqual(hash, root);
}
var LEAF_PREFIX, NODE_PREFIX, hashLeaf, hashChildren, isIndex, bitLength, popCount;
var init_merkle = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/merkle.js"() {
    init_crypto();
    init_encoding();
    LEAF_PREFIX = new Uint8Array([0]);
    NODE_PREFIX = new Uint8Array([1]);
    hashLeaf = (data) => sha256(concatBytes(LEAF_PREFIX, data));
    hashChildren = (left, right) => sha256(concatBytes(NODE_PREFIX, left, right));
    isIndex = (n) => Number.isSafeInteger(n) && n >= 0;
    bitLength = (n) => n === 0 ? 0 : BigInt(n).toString(2).length;
    popCount = (n) => BigInt(n).toString(2).split("1").length - 1;
  }
});

// node_modules/@freedomofpress/crypto-browser/dist/index.js
var init_dist = __esm({
  "node_modules/@freedomofpress/crypto-browser/dist/index.js"() {
    init_error();
    init_length();
    init_obj();
    init_parse();
    init_tag();
    init_canonicalize();
    init_crypto();
    init_encoding();
    init_interfaces();
    init_merkle();
    init_pem();
    init_stream();
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/crypto.js
function getRoleKeys(keys, keyids) {
  const roleKeys = new Map(keys);
  for (const key of keys.keys()) {
    if (!keyids.includes(key)) {
      roleKeys.delete(key);
    }
  }
  return roleKeys;
}
async function loadKeys(keys) {
  const importedKeys = /* @__PURE__ */ new Map();
  for (const keyId in keys) {
    const key = keys[keyId];
    const canonicalBytes = stringToUint8Array(canonicalizeOLPC(key));
    const verified_keyId = Uint8ArrayToHex(await sha256(canonicalBytes));
    if (importedKeys.has(verified_keyId)) {
      throw new Error("Duplicate keyId found!");
    }
    if (verified_keyId !== keyId) {
      console.warn(`KeyId ${keyId} does not match the expected ${verified_keyId}, importing anyway the provided one for proper referencing.`);
    }
    importedKeys.set(keyId, await importKey(key.keytype, key.scheme, key.keyval.public));
  }
  return importedKeys;
}
async function checkSignatures(keys, roleKeys, signed, signatures, threshold) {
  if (threshold < 1) {
    throw new Error("Threshold must be at least 1");
  }
  if (threshold > keys.size) {
    throw new Error("Threshold is bigger than the number of keys provided, something is wrong.");
  }
  const keyIds = new Set(roleKeys);
  const signed_canon = canonicalizeOLPC(signed);
  let valid_signatures = 0;
  for (const signature of signatures) {
    if (!keyIds.has(signature.keyid)) {
      continue;
    }
    keyIds.delete(signature.keyid);
    const key = keys.get(signature.keyid);
    if (!key) {
      throw new Error("Keyid was empty.");
    }
    let sig;
    try {
      sig = hexToUint8Array(signature.sig);
    } catch {
      continue;
    }
    const curve = key.algorithm.namedCurve;
    const hash = curve === "P-384" ? "sha384" : curve === "P-521" ? "sha512" : "sha256";
    if (await verifySignature(key, stringToUint8Array(signed_canon), sig, hash) === true) {
      valid_signatures++;
    }
  }
  if (valid_signatures >= threshold) {
    return true;
  } else {
    return false;
  }
}
var init_crypto2 = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/crypto.js"() {
    init_dist();
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/storage/encoding.js
function isRawBytesWrapper(value) {
  return value != null && typeof value === "object" && "__raw_bytes__" in value && typeof value.__raw_bytes__ === "string";
}
function decodeRawBytesWrapper(wrapper) {
  const bytes = base64ToUint8Array(wrapper.__raw_bytes__);
  return JSON.parse(Uint8ArrayToString(bytes));
}
function createRawBytesWrapper(value) {
  return { __raw_bytes__: Uint8ArrayToBase64(value) };
}
var init_encoding2 = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/storage/encoding.js"() {
    init_dist();
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/storage/browser.js
var ExtensionStorageBackend;
var init_browser = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/storage/browser.js"() {
    init_encoding2();
    ExtensionStorageBackend = class {
      async read(key) {
        const result = await browser.storage.local.get(key);
        const value = result[key];
        if (isRawBytesWrapper(value)) {
          return decodeRawBytesWrapper(value);
        }
        return value;
      }
      async write(key, value) {
        await browser.storage.local.set({ [key]: value });
      }
      async writeRaw(key, value) {
        await browser.storage.local.set({ [key]: createRawBytesWrapper(value) });
      }
      async delete(key) {
        await browser.storage.local.remove(key);
      }
    };
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/storage/localstorage.js
var LocalStorageBackend;
var init_localstorage = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/storage/localstorage.js"() {
    init_encoding2();
    LocalStorageBackend = class {
      async read(key) {
        const value = localStorage.getItem(key);
        if (value) {
          const parsed = JSON.parse(value);
          if (isRawBytesWrapper(parsed)) {
            return decodeRawBytesWrapper(parsed);
          }
          return parsed;
        }
      }
      async write(key, value) {
        localStorage.setItem(key, JSON.stringify(value));
      }
      async writeRaw(key, value) {
        localStorage.setItem(key, JSON.stringify(createRawBytesWrapper(value)));
      }
      async delete(key) {
        localStorage.removeItem(key);
      }
    };
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/storage/memory.js
var MemoryBackend;
var init_memory = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/storage/memory.js"() {
    init_encoding2();
    MemoryBackend = class {
      constructor() {
        this.cache = /* @__PURE__ */ new Map();
      }
      async read(key) {
        const value = this.cache.get(key);
        if (!value)
          return void 0;
        if (isRawBytesWrapper(value)) {
          return decodeRawBytesWrapper(value);
        }
        return value;
      }
      async write(key, value) {
        this.cache.set(key, value);
      }
      async writeRaw(key, value) {
        this.cache.set(key, createRawBytesWrapper(value));
      }
      async delete(key) {
        this.cache.delete(key);
      }
    };
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/types.js
var Roles, TOP_LEVEL_ROLE_NAMES;
var init_types = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/types.js"() {
    init_dist();
    (function(Roles2) {
      Roles2["Root"] = "root";
      Roles2["Timestamp"] = "timestamp";
      Roles2["Snapshot"] = "snapshot";
      Roles2["Targets"] = "targets";
    })(Roles || (Roles = {}));
    TOP_LEVEL_ROLE_NAMES = [
      Roles.Root,
      Roles.Targets,
      Roles.Snapshot,
      Roles.Timestamp
    ];
  }
});

// node_modules/@freedomofpress/tuf-browser/dist/tuf.js
var tuf_exports = {};
__export(tuf_exports, {
  TUFClient: () => TUFClient
});
var TUFClient;
var init_tuf = __esm({
  "node_modules/@freedomofpress/tuf-browser/dist/tuf.js"() {
    init_dist();
    init_crypto2();
    init_browser();
    init_localstorage();
    init_memory();
    init_types();
    TUFClient = class {
      constructor(repositoryUrl, startingRoot, namespace, targetBaseUrl, options) {
        this.repositoryUrl = repositoryUrl;
        this.targetBaseUrl = targetBaseUrl || repositoryUrl;
        this.startingRoot = startingRoot;
        this.namespace = namespace;
        if (options?.backend) {
          this.backend = options.backend;
        } else if (options?.disableCache) {
          this.backend = new MemoryBackend();
        } else if (typeof browser !== "undefined" && browser.storage?.local) {
          this.backend = new ExtensionStorageBackend();
        } else if (typeof localStorage !== "undefined") {
          this.backend = new LocalStorageBackend();
        } else {
          this.backend = new MemoryBackend();
        }
      }
      getCacheKey(key) {
        if (key.startsWith("/") || key.startsWith("./") || key.includes("..") || key.includes("\\")) {
          throw new Error(`key contains an invalid pattern (${key})`);
        }
        return `${this.namespace}/${key}.json`;
      }
      async getFromCache(key) {
        const namespacedKey = this.getCacheKey(key);
        return await this.backend.read(namespacedKey);
      }
      async setInCache(key, value) {
        const namespacedKey = this.getCacheKey(key);
        await this.backend.write(namespacedKey, value);
      }
      async fetchMetafileBase(role, version, target = false) {
        let url;
        role = encodeURIComponent(role);
        if (!target) {
          url = version !== -1 ? `${this.repositoryUrl}${version}.${role}.json` : `${this.repositoryUrl}${role}.json`;
        } else {
          url = `${this.repositoryUrl}${version}.${role}`;
        }
        const response = await fetch(url);
        if (!response.ok) {
          throw new Error(`Failed to fetch file: ${response.status} ${response.statusText}`);
        }
        return response;
      }
      validateMetadata(metadata) {
        const seenKeyIds = /* @__PURE__ */ new Set();
        for (const sig of metadata.signatures) {
          if (seenKeyIds.has(sig.keyid)) {
            throw new Error(`Duplicate signature found for keyid: ${sig.keyid}`);
          }
          seenKeyIds.add(sig.keyid);
        }
        const specVersion = metadata.signed.spec_version;
        if (!specVersion) {
          throw new Error("spec_version is required");
        }
        const parts = specVersion.split(".");
        if (parts.length < 2 || parts.length > 3) {
          throw new Error(`Invalid spec_version format: ${specVersion}`);
        }
        if (!parts.every((p) => /^\d+$/.test(p))) {
          throw new Error(`spec_version parts must be numeric: ${specVersion}`);
        }
        if (parts[0] !== "1") {
          throw new Error(`Unsupported spec_version major version: ${parts[0]} (expected 1)`);
        }
      }
      async fetchMetafileJson(role, version = -1) {
        const response = await this.fetchMetafileBase(role, version);
        const metadata = await response.json();
        this.validateMetadata(metadata);
        return metadata;
      }
      async fetchMetafileBinary(role, version = -1, target = false) {
        const response = await this.fetchMetafileBase(role, version, target);
        return new Uint8Array(await response.arrayBuffer());
      }
      bootstrapRoot(file) {
        try {
          const metadata = JSON.parse(file);
          this.validateMetadata(metadata);
          return metadata;
        } catch (error) {
          throw new Error(`Failed to load the JSON file:  ${error}`);
        }
      }
      async verifyHashes(data, hashes, context) {
        if (!hashes)
          return;
        const hashAlgoMap = {
          sha256: HashAlgorithms.SHA256,
          sha384: HashAlgorithms.SHA384,
          sha512: HashAlgorithms.SHA512
        };
        for (const [algo, expectedHash] of Object.entries(hashes)) {
          const cryptoAlgo = hashAlgoMap[algo];
          if (!cryptoAlgo) {
            throw new Error(`${context}: unsupported hash algorithm '${algo}'`);
          }
          const computedHash = Uint8ArrayToHex(await digest(cryptoAlgo, data));
          if (expectedHash !== computedHash) {
            throw new Error(`${context}: ${algo} hash mismatch`);
          }
        }
      }
      // This function supports ECDSA (256, 385, 521), Ed25519 in Hex or PEM format
      // it is possible to support certain cases of RSA, but it is not really useful for now
      // Returns a mapping keyid (hexstring) -> CryptoKey object
      async loadRoot(json, oldroot) {
        if (json.signed._type !== Roles.Root) {
          throw new Error("Loading the wrong metafile as root.");
        }
        let keys;
        let threshold;
        let roleKeys;
        if (oldroot == void 0) {
          keys = await loadKeys(json.signed.keys);
          roleKeys = json.signed.roles.root.keyids;
          threshold = json.signed.roles.root.threshold;
        } else {
          keys = oldroot.keys;
          roleKeys = oldroot.roles["root"].keyids;
          threshold = oldroot.threshold;
        }
        if (await checkSignatures(keys, roleKeys, json.signed, json.signatures, threshold) !== true) {
          throw new Error("Failed to verify metafile.");
        }
        keys = await loadKeys(json.signed.keys);
        if (!Number.isSafeInteger(json.signed.version) || json.signed.version < 1) {
          throw new Error("There is something wrong with the root version number.");
        }
        for (const role of TOP_LEVEL_ROLE_NAMES) {
          if (!json.signed.roles[role]) {
            throw new Error(`Missing required top-level role: ${role}`);
          }
        }
        for (const [roleName, role] of Object.entries(json.signed.roles)) {
          const keyidSet = new Set(role.keyids);
          if (keyidSet.size !== role.keyids.length) {
            throw new Error(`Duplicate key IDs found in role: ${roleName}`);
          }
        }
        return {
          keys,
          version: json.signed.version,
          expires: new Date(json.signed.expires),
          threshold: json.signed.roles.root.threshold,
          consistent_snapshot: json.signed.consistent_snapshot,
          roles: json.signed.roles
        };
      }
      async updateRoot(frozenTimestamp) {
        let rootJson = await this.getFromCache(Roles.Root);
        if (!rootJson) {
          rootJson = await this.bootstrapRoot(this.startingRoot);
        }
        let root = await this.loadRoot(rootJson);
        const oldRoot = root;
        let newroot;
        let newrootJson;
        for (let new_version = root.version + 1; new_version < Number.MAX_SAFE_INTEGER; new_version++) {
          try {
            newrootJson = await this.fetchMetafileJson(Roles.Root, new_version);
          } catch (e) {
            if (e instanceof Error && e.message.includes("Failed to fetch")) {
              break;
            }
            throw e;
          }
          if (newrootJson.signed.version !== new_version) {
            throw new Error(`Version mismatch: URL version ${new_version} but file contains version ${newrootJson.signed.version}`);
          }
          if (newrootJson.signed?._type !== Roles.Root) {
            throw new Error("Incorrect metadata type for root.");
          }
          newroot = await this.loadRoot(newrootJson, root);
          if (newroot.version !== root.version + 1) {
            throw new Error(`Root version must be exactly ${root.version + 1}, got ${newroot.version}. Probable rollback attack.`);
          }
          newroot = await this.loadRoot(newrootJson);
          root = newroot;
          await this.setInCache(Roles.Root, newrootJson);
        }
        if (root.expires <= frozenTimestamp) {
          throw new Error("Freeze attack on the root metafile.");
        }
        if (root.version > oldRoot.version) {
          const timestampKeysChanged = JSON.stringify(root.roles.timestamp.keyids.sort()) !== JSON.stringify(oldRoot.roles.timestamp.keyids.sort());
          const snapshotKeysChanged = JSON.stringify(root.roles.snapshot.keyids.sort()) !== JSON.stringify(oldRoot.roles.snapshot.keyids.sort());
          const targetsKeysChanged = JSON.stringify(root.roles.targets.keyids.sort()) !== JSON.stringify(oldRoot.roles.targets.keyids.sort());
          if (timestampKeysChanged) {
            await this.backend.delete(this.getCacheKey(Roles.Timestamp));
            await this.backend.delete(this.getCacheKey(Roles.Snapshot));
            await this.backend.delete(this.getCacheKey(Roles.Targets));
          }
          if (snapshotKeysChanged) {
            await this.backend.delete(this.getCacheKey(Roles.Snapshot));
            await this.backend.delete(this.getCacheKey(Roles.Targets));
          }
          if (targetsKeysChanged) {
            await this.backend.delete(this.getCacheKey(Roles.Targets));
          }
        }
        return root;
      }
      async updateTimestamp(root, frozenTimestamp) {
        const keys = getRoleKeys(root.keys, root.roles.timestamp.keyids);
        if (keys.size < 1) {
          throw new Error("No valid keys found for the timestamp role.");
        }
        const cachedTimestamp = await this.getFromCache(Roles.Timestamp);
        const newTimestampRaw = await this.fetchMetafileBinary(Roles.Timestamp, -1);
        const newTimestamp = JSON.parse(Uint8ArrayToString(newTimestampRaw));
        this.validateMetadata(newTimestamp);
        if (newTimestamp.signed._type !== Roles.Timestamp) {
          throw new Error(`Invalid metadata type: expected ${Roles.Timestamp}, got ${newTimestamp.signed._type}`);
        }
        if (!newTimestamp.signed.meta || !newTimestamp.signed.meta["snapshot.json"]) {
          throw new Error("Timestamp metadata missing required meta['snapshot.json']");
        }
        if (await checkSignatures(keys, root.roles["timestamp"].keyids, newTimestamp.signed, newTimestamp.signatures, root.roles.timestamp.threshold) !== true) {
          throw new Error("Failed verifying timestamp role signature(s).");
        }
        if (cachedTimestamp !== void 0) {
          if (newTimestamp.signed.version < cachedTimestamp.signed.version) {
            throw new Error("New timestamp file has a lower version that the currently cached one.");
          }
          if (newTimestamp.signed.version == cachedTimestamp.signed.version) {
            return null;
          }
          if (newTimestamp.signed.meta["snapshot.json"].version < cachedTimestamp.signed.meta["snapshot.json"].version) {
            throw new Error("Timestamp has been updated, but snapshot version has been rolled back.");
          }
        }
        if (new Date(newTimestamp.signed.expires) <= frozenTimestamp) {
          throw new Error("Freeze attack on the timestamp metafile.");
        }
        await this.backend.writeRaw(this.getCacheKey(Roles.Timestamp), newTimestampRaw);
        return newTimestamp;
      }
      async updateSnapshot(root, frozenTimestamp, timestampMeta) {
        const version = timestampMeta.signed.meta["snapshot.json"].version;
        const keys = getRoleKeys(root.keys, root.roles.snapshot.keyids);
        const cachedSnapshot = await this.getFromCache(Roles.Snapshot);
        let newSnapshotRaw;
        if (root.consistent_snapshot) {
          newSnapshotRaw = await this.fetchMetafileBinary(Roles.Snapshot, version);
        } else {
          newSnapshotRaw = await this.fetchMetafileBinary(Roles.Snapshot, -1);
        }
        const snapshotMeta = timestampMeta.signed.meta["snapshot.json"];
        if (snapshotMeta.length !== void 0) {
          if (newSnapshotRaw.length !== snapshotMeta.length) {
            throw new Error(`Snapshot length mismatch: expected ${snapshotMeta.length}, got ${newSnapshotRaw.length}`);
          }
        }
        await this.verifyHashes(newSnapshotRaw, snapshotMeta.hashes, "Snapshot");
        const newSnapshot = JSON.parse(Uint8ArrayToString(newSnapshotRaw));
        this.validateMetadata(newSnapshot);
        if (newSnapshot.signed._type !== Roles.Snapshot) {
          throw new Error(`Invalid metadata type: expected ${Roles.Snapshot}, got ${newSnapshot.signed._type}`);
        }
        if (!newSnapshot.signed.meta || !newSnapshot.signed.meta["targets.json"]) {
          throw new Error("Snapshot metadata missing required meta['targets.json']");
        }
        if (await checkSignatures(keys, root.roles["snapshot"].keyids, newSnapshot.signed, newSnapshot.signatures, root.roles.snapshot.threshold) !== true) {
          throw new Error("Failed verifying snapshot role signature(s).");
        }
        if (newSnapshot.signed.version !== version) {
          throw new Error(`Snapshot version mismatch: URL version ${version} but file contains version ${newSnapshot.signed.version}`);
        }
        if (cachedSnapshot !== void 0) {
          for (const [target] of Object.entries(cachedSnapshot.signed.meta)) {
            if (target in newSnapshot.signed.meta !== true) {
              throw new Error("Target that was listed in an older snapshot was dropped in a newer one.");
            }
            if (newSnapshot.signed.meta[target].version < cachedSnapshot.signed.meta[target].version) {
              throw new Error("Target version in newer snapshot is lower than the cached one. Probable rollback attack.");
            }
          }
        }
        if (new Date(newSnapshot.signed.expires) <= frozenTimestamp) {
          throw new Error("Freeze attack on the snapshot metafile.");
        }
        await this.backend.writeRaw(this.getCacheKey(Roles.Snapshot), newSnapshotRaw);
        return newSnapshot.signed.meta;
      }
      async updateTargets(root, frozenTimestamp, snapshot) {
        const keys = getRoleKeys(root.keys, root.roles.targets.keyids);
        const cachedTargets = await this.getFromCache(Roles.Targets);
        let newTargetsRaw;
        if (root.consistent_snapshot) {
          newTargetsRaw = await this.fetchMetafileBinary(Roles.Targets, snapshot[`${Roles.Targets}.json`].version);
        } else {
          newTargetsRaw = await this.fetchMetafileBinary(Roles.Targets, -1);
        }
        const targetsMeta = snapshot[`${Roles.Targets}.json`];
        if (targetsMeta.length !== void 0) {
          if (newTargetsRaw.length !== targetsMeta.length) {
            throw new Error(`Targets length mismatch: expected ${targetsMeta.length}, got ${newTargetsRaw.length}`);
          }
        }
        await this.verifyHashes(newTargetsRaw, targetsMeta.hashes, "Targets");
        const newTargets = JSON.parse(Uint8ArrayToString(newTargetsRaw));
        this.validateMetadata(newTargets);
        if (newTargets.signed._type !== Roles.Targets) {
          throw new Error(`Invalid metadata type: expected ${Roles.Targets}, got ${newTargets.signed._type}`);
        }
        if (await checkSignatures(keys, root.roles["targets"].keyids, newTargets.signed, newTargets.signatures, root.roles.targets.threshold) !== true) {
          throw new Error(`Failed verifying targets role.`);
        }
        const expectedVersion = snapshot[`${Roles.Targets}.json`].version;
        if (newTargets.signed.version !== expectedVersion) {
          throw new Error(`Targets version mismatch: URL version ${expectedVersion} but file contains version ${newTargets.signed.version}`);
        }
        if (cachedTargets !== void 0 && newTargets.signed.version < cachedTargets.signed.version) {
          throw new Error("Targets version is lower than the cached one. Probable rollback attack.");
        }
        if (new Date(newTargets.signed.expires) <= frozenTimestamp) {
          throw new Error("Freeze attack on the targets metafile.");
        }
        await this.backend.writeRaw(this.getCacheKey(Roles.Targets), newTargetsRaw);
      }
      async listSignedTargets() {
        const cachedTargets = await this.getFromCache(Roles.Targets);
        const filenames = [];
        if (cachedTargets) {
          for (const filename of Object.keys(cachedTargets.signed.targets)) {
            filenames.push(filename);
          }
        }
        return filenames;
      }
      async fetchTarget(name) {
        const cachedTargets = await this.getFromCache(Roles.Targets);
        if (cachedTargets === void 0) {
          throw new Error("Failed to find the targets metafile when it should have existed.");
        }
        if (!(name in cachedTargets.signed.targets)) {
          throw new Error(`${name} not present in the targets role.`);
        }
        const targetInfo = cachedTargets.signed.targets[name];
        const targetHashes = targetInfo.hashes;
        let hashForUrl;
        if (targetHashes.sha256) {
          hashForUrl = targetHashes.sha256;
        } else if (targetHashes.sha512) {
          hashForUrl = targetHashes.sha512;
        } else {
          throw new Error(`No supported hash algorithm found for ${name}. Available: ${Object.keys(targetHashes).join(", ")}`);
        }
        const lastSlash = name.lastIndexOf("/");
        const targetUrl = lastSlash === -1 ? `${this.targetBaseUrl}${hashForUrl}.${name}` : `${this.targetBaseUrl}${name.substring(0, lastSlash + 1)}${hashForUrl}.${name.substring(lastSlash + 1)}`;
        const response = await fetch(targetUrl);
        if (!response.ok) {
          throw new Error(`Failed to fetch target: ${response.status} ${response.statusText}`);
        }
        const raw_file = new Uint8Array(await response.arrayBuffer());
        if (raw_file.byteLength !== targetInfo.length) {
          throw new Error(`${name} length mismatch: expected ${targetInfo.length}, got ${raw_file.byteLength}`);
        }
        await this.verifyHashes(raw_file, targetHashes, `Target '${name}'`);
        return raw_file.buffer;
      }
      async updateTUF() {
        const frozenTimestamp = /* @__PURE__ */ new Date();
        const root = await this.updateRoot(frozenTimestamp);
        const timestampMeta = await this.updateTimestamp(root, frozenTimestamp);
        if (timestampMeta === null) {
          return;
        }
        const snapshot = await this.updateSnapshot(root, frozenTimestamp, timestampMeta);
        await this.updateTargets(root, frozenTimestamp, snapshot);
      }
      async getTarget(name) {
        return await this.fetchTarget(name);
      }
    };
  }
});

// node_modules/@freedomofpress/sigstore-browser/dist/trust/tuf-root.js
var tuf_root_exports = {};
__export(tuf_root_exports, {
  default: () => tuf_root_default
});
var tuf_root_default;
var init_tuf_root = __esm({
  "node_modules/@freedomofpress/sigstore-browser/dist/trust/tuf-root.js"() {
    tuf_root_default = "ewogInNpZ25hdHVyZXMiOiBbCiAgewogICAia2V5aWQiOiAiNmYyNjAwODlkNTkyM2RhZjIwMTY2Y2E2NTdjNTQzYWY2MTgzNDZhYjk3MTg4NGE5OTk2MmIwMTk4OGJiZTBjMyIsCiAgICJzaWciOiAiIgogIH0sCiAgewogICAia2V5aWQiOiAiZTcxYTU0ZDU0MzgzNWJhODZhZGFkOTQ2MDM3OWM3NjQxZmI4NzI2ZDE2NGVhNzY2ODAxYTFjNTIyYWJhN2VhMiIsCiAgICJzaWciOiAiMzA0NTAyMjEwMGJiZGRkNDY0ZjgwNjZjZWI4OGJhNzg3Mzc1YzEyY2Q2MzMwNjgwZTA4YzI5MTA3MDNlNjUzOGM3MWNjNzlhZDIwMjIwNTE5MGIwNmU0NTM3ZmU5NjFiM2VmODFmZTY4ZWRjZDAwODljMTlmOTE5YWZlZDQyM2I5YWFmZDcwMDY0MTE1MyIKICB9LAogIHsKICAgImtleWlkIjogIjIyZjRjYWVjNmQ4ZTZmOTU1NWFmNjZiM2Q0YzNjYjA2YTNiYjIzZmRjN2UzOWM5MTZjNjFmNDYyZTZmNTJiMDYiLAogICAic2lnIjogIjMwNDQwMjIwNjkzMDZjZDUyNTdmNzMyYTc0MGMxYWZlNjBhOGU0MzNjNWRlNThlYWZlYWRiZTk5YzMzNmM5YzcxZDE5OGNmODAyMjAwZDc3Mzk1M2FlN2RiYzQ4ZDNlNWJhZDlhNmY2NGJhZmZmMTk2YjdlMmFkNGE1MmExOTUxOTM2N2Q0N2RjMDQyIgogIH0sCiAgewogICAia2V5aWQiOiAiNjE2NDM4MzgxMjViNDQwYjQwZGI2OTQyZjVjYjVhMzFjMGRjMDQzNjgzMTZlYjJhYWE1OGI5NTkwNGE1ODIyMiIsCiAgICJzaWciOiAiMzA0NDAyMjA0ZDIxYTJlYzgwZGY2NmU2MWY2ZmUyOTEyOTUxZGM0N2RmODM2MDM2ZjhjMGFiMTA4MTZkMzc1ZTcxZGJmNzllMDIyMDU0N2FkY2UxYWZkZjA0ZTY3OTRlZmEyMDNkZDUyNjRjNmY3ZTBlZjc4ZTU3ZmU5MzRiMGQyNmNiOTk0ZWVjNzYiCiAgfSwKICB7CiAgICJrZXlpZCI6ICJhNjg3ZTViZjRmYWI4MmIwZWU1OGQ0NmUwNWM5NTM1MTQ1YTJjOWFmYjQ1OGY0M2Q0MmI0NWNhMGZkY2UyYTcwIiwKICAgInNpZyI6ICIzMDQ1MDIyMDYwODI2NDk2NTU3MTQ0ZWIxNjQ5ODkzZWQ1ZjZmNGVhNTQ1MzZmZWIwY2E4MmY4Yjg5YWU2NDFiZTM5NzQzZTUwMjIxMDBhZDcxMThiNWU5ZDQ4MzczMjYyMDZlNDEyZmM2ZGEyOTk5OTI1ZDExMDMyOGE3YzE2NmIwNmM2MjQzMzZjOTNmIgogIH0sCiAgewogICAia2V5aWQiOiAiMTgzZTY0ZjM3NjcwZGMxM2NhMGQyODk5NWEzMDUzZjM3NDA5NTRkZGNlNDQzMjFhNDFlNDY1MzRjZjQ0ZTYzMiIsCiAgICJzaWciOiAiMzA0NjAyMjEwMGQ4MTc5NDM5YzJlNzNlYjBjMTczM2FiZWU3ZmFmODMyZGNhZWE3MjYzZWRjYjQ5MTk4OTFjM2EyNDdmMDU5MjMwMjIxMDBlMWE0MzdlMDc5N2U4MDNmOWI3MmRjOWQyZDkyMTU1YjBhMjI3MGMyNGVmZGQ1ZjRiM2E1ZDhmMGIwZjQzMWE3IgogIH0KIF0sCiAic2lnbmVkIjogewogICJfdHlwZSI6ICJyb290IiwKICAiY29uc2lzdGVudF9zbmFwc2hvdCI6IHRydWUsCiAgImV4cGlyZXMiOiAiMjAyNi0wMS0yMlQxMzowNTo1OVoiLAogICJrZXlzIjogewogICAiMGM4NzQzMmMzYmYwOWZkOTkxODlmZGMzMmZhNWVhZWRmNGU0YTVmYWM3YmFiNzNmYTA0YTJlMGZjNjRhZjZmNSI6IHsKICAgICJrZXlpZF9oYXNoX2FsZ29yaXRobXMiOiBbCiAgICAgInNoYTI1NiIsCiAgICAgInNoYTUxMiIKICAgIF0sCiAgICAia2V5dHlwZSI6ICJlY2RzYSIsCiAgICAia2V5dmFsIjogewogICAgICJwdWJsaWMiOiAiLS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS1cbk1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRVdSaUdyNStqKzNKNVNzSCtadHI1bkUySDJ3TzdcbkJWK25PM3M5M2dMY2ExOHFUT3pIWTFvV3lBR0R5a01Tc0dUVUJTdDlEK0FuMEtmS3NEMm1mU000MlE9PVxuLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tXG4iCiAgICB9LAogICAgInNjaGVtZSI6ICJlY2RzYS1zaGEyLW5pc3RwMjU2IiwKICAgICJ4LXR1Zi1vbi1jaS1vbmxpbmUtdXJpIjogImdjcGttczpwcm9qZWN0cy9zaWdzdG9yZS1yb290LXNpZ25pbmcvbG9jYXRpb25zL2dsb2JhbC9rZXlSaW5ncy9yb290L2NyeXB0b0tleXMvdGltZXN0YW1wL2NyeXB0b0tleVZlcnNpb25zLzEiCiAgIH0sCiAgICIxODNlNjRmMzc2NzBkYzEzY2EwZDI4OTk1YTMwNTNmMzc0MDk1NGRkY2U0NDMyMWE0MWU0NjUzNGNmNDRlNjMyIjogewogICAgImtleXR5cGUiOiAiZWNkc2EiLAogICAgImtleXZhbCI6IHsKICAgICAicHVibGljIjogIi0tLS0tQkVHSU4gUFVCTElDIEtFWS0tLS0tXG5NRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVNeHBQT0pDSVo1b3RHNDEwNmZHSnNlRVFpM1Y5XG5wa01ZUTR1eVY5VGoxTTdXSFhJeUxHK2prZnZ1RzBnbFExSlpiUlpaQlYzZ0FSNHNvamRHSElTZW93PT1cbi0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLVxuIgogICAgfSwKICAgICJzY2hlbWUiOiAiZWNkc2Etc2hhMi1uaXN0cDI1NiIsCiAgICAieC10dWYtb24tY2kta2V5b3duZXIiOiAiQGxhbmNlIgogICB9LAogICAiMjJmNGNhZWM2ZDhlNmY5NTU1YWY2NmIzZDRjM2NiMDZhM2JiMjNmZGM3ZTM5YzkxNmM2MWY0NjJlNmY1MmIwNiI6IHsKICAgICJrZXlpZF9oYXNoX2FsZ29yaXRobXMiOiBbCiAgICAgInNoYTI1NiIsCiAgICAgInNoYTUxMiIKICAgIF0sCiAgICAia2V5dHlwZSI6ICJlY2RzYSIsCiAgICAia2V5dmFsIjogewogICAgICJwdWJsaWMiOiAiLS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS1cbk1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRXpCelZPbUhDUG9qTVZMU0kzNjRXaWlWOE5QckRcbjZJZ1J4Vmxpc2t6L3YreTNKRVI1bWNWR2NPTmxpRGNXTUM1SjJsZkhtalBOUGhiNEg3eG04THpmU0E9PVxuLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tXG4iCiAgICB9LAogICAgInNjaGVtZSI6ICJlY2RzYS1zaGEyLW5pc3RwMjU2IiwKICAgICJ4LXR1Zi1vbi1jaS1rZXlvd25lciI6ICJAc2FudGlhZ290b3JyZXMiCiAgIH0sCiAgICI2MTY0MzgzODEyNWI0NDBiNDBkYjY5NDJmNWNiNWEzMWMwZGMwNDM2ODMxNmViMmFhYTU4Yjk1OTA0YTU4MjIyIjogewogICAgImtleWlkX2hhc2hfYWxnb3JpdGhtcyI6IFsKICAgICAic2hhMjU2IiwKICAgICAic2hhNTEyIgogICAgXSwKICAgICJrZXl0eXBlIjogImVjZHNhIiwKICAgICJrZXl2YWwiOiB7CiAgICAgInB1YmxpYyI6ICItLS0tLUJFR0lOIFBVQkxJQyBLRVktLS0tLVxuTUZrd0V3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFaW5pa1NzQVFtWWtOZUg1ZVlxL0NuSXpMYWFjT1xueGxTYWF3UURPd3FLeS90Q3F4cTV4eFBTSmMyMUs0V0loczlHeU9rS2Z6dWVZM0dJTHpjTUpaNGNXdz09XG4tLS0tLUVORCBQVUJMSUMgS0VZLS0tLS1cbiIKICAgIH0sCiAgICAic2NoZW1lIjogImVjZHNhLXNoYTItbmlzdHAyNTYiLAogICAgIngtdHVmLW9uLWNpLWtleW93bmVyIjogIkBib2JjYWxsYXdheSIKICAgfSwKICAgImE2ODdlNWJmNGZhYjgyYjBlZTU4ZDQ2ZTA1Yzk1MzUxNDVhMmM5YWZiNDU4ZjQzZDQyYjQ1Y2EwZmRjZTJhNzAiOiB7CiAgICAia2V5aWRfaGFzaF9hbGdvcml0aG1zIjogWwogICAgICJzaGEyNTYiLAogICAgICJzaGE1MTIiCiAgICBdLAogICAgImtleXR5cGUiOiAiZWNkc2EiLAogICAgImtleXZhbCI6IHsKICAgICAicHVibGljIjogIi0tLS0tQkVHSU4gUFVCTElDIEtFWS0tLS0tXG5NRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUUwZ2hyaDkyTHcxWXIzaWRHVjVXcUN0TURCOEN4XG4rRDhoZEM0dzJaTE5JcGxWUm9WR0xza1lhM2doZU15T2ppSjhrUGkxNWFRMi8vN1Arb2o3VXZKUEd3PT1cbi0tLS0tRU5EIFBVQkxJQyBLRVktLS0tLVxuIgogICAgfSwKICAgICJzY2hlbWUiOiAiZWNkc2Etc2hhMi1uaXN0cDI1NiIsCiAgICAieC10dWYtb24tY2kta2V5b3duZXIiOiAiQGpvc2h1YWdsIgogICB9LAogICAiZTcxYTU0ZDU0MzgzNWJhODZhZGFkOTQ2MDM3OWM3NjQxZmI4NzI2ZDE2NGVhNzY2ODAxYTFjNTIyYWJhN2VhMiI6IHsKICAgICJrZXlpZF9oYXNoX2FsZ29yaXRobXMiOiBbCiAgICAgInNoYTI1NiIsCiAgICAgInNoYTUxMiIKICAgIF0sCiAgICAia2V5dHlwZSI6ICJlY2RzYSIsCiAgICAia2V5dmFsIjogewogICAgICJwdWJsaWMiOiAiLS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS1cbk1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRUVYc3ozU1pYRmI4ak1WNDJqNnBKbHlqYmpSOEtcbk4zQndvY2V4cTZMTUliNXFzV0tPUXZMTjE2TlVlZkxjNEhzd09vdW1Sc1ZWYWFqU3BRUzZmb2JrUnc9PVxuLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tXG4iCiAgICB9LAogICAgInNjaGVtZSI6ICJlY2RzYS1zaGEyLW5pc3RwMjU2IiwKICAgICJ4LXR1Zi1vbi1jaS1rZXlvd25lciI6ICJAbW5tNjc4IgogICB9CiAgfSwKICAicm9sZXMiOiB7CiAgICJyb290IjogewogICAgImtleWlkcyI6IFsKICAgICAiZTcxYTU0ZDU0MzgzNWJhODZhZGFkOTQ2MDM3OWM3NjQxZmI4NzI2ZDE2NGVhNzY2ODAxYTFjNTIyYWJhN2VhMiIsCiAgICAgIjIyZjRjYWVjNmQ4ZTZmOTU1NWFmNjZiM2Q0YzNjYjA2YTNiYjIzZmRjN2UzOWM5MTZjNjFmNDYyZTZmNTJiMDYiLAogICAgICI2MTY0MzgzODEyNWI0NDBiNDBkYjY5NDJmNWNiNWEzMWMwZGMwNDM2ODMxNmViMmFhYTU4Yjk1OTA0YTU4MjIyIiwKICAgICAiYTY4N2U1YmY0ZmFiODJiMGVlNThkNDZlMDVjOTUzNTE0NWEyYzlhZmI0NThmNDNkNDJiNDVjYTBmZGNlMmE3MCIsCiAgICAgIjE4M2U2NGYzNzY3MGRjMTNjYTBkMjg5OTVhMzA1M2YzNzQwOTU0ZGRjZTQ0MzIxYTQxZTQ2NTM0Y2Y0NGU2MzIiCiAgICBdLAogICAgInRocmVzaG9sZCI6IDMKICAgfSwKICAgInNuYXBzaG90IjogewogICAgImtleWlkcyI6IFsKICAgICAiMGM4NzQzMmMzYmYwOWZkOTkxODlmZGMzMmZhNWVhZWRmNGU0YTVmYWM3YmFiNzNmYTA0YTJlMGZjNjRhZjZmNSIKICAgIF0sCiAgICAidGhyZXNob2xkIjogMSwKICAgICJ4LXR1Zi1vbi1jaS1leHBpcnktcGVyaW9kIjogMzY1MCwKICAgICJ4LXR1Zi1vbi1jaS1zaWduaW5nLXBlcmlvZCI6IDM2NQogICB9LAogICAidGFyZ2V0cyI6IHsKICAgICJrZXlpZHMiOiBbCiAgICAgImU3MWE1NGQ1NDM4MzViYTg2YWRhZDk0NjAzNzljNzY0MWZiODcyNmQxNjRlYTc2NjgwMWExYzUyMmFiYTdlYTIiLAogICAgICIyMmY0Y2FlYzZkOGU2Zjk1NTVhZjY2YjNkNGMzY2IwNmEzYmIyM2ZkYzdlMzljOTE2YzYxZjQ2MmU2ZjUyYjA2IiwKICAgICAiNjE2NDM4MzgxMjViNDQwYjQwZGI2OTQyZjVjYjVhMzFjMGRjMDQzNjgzMTZlYjJhYWE1OGI5NTkwNGE1ODIyMiIsCiAgICAgImE2ODdlNWJmNGZhYjgyYjBlZTU4ZDQ2ZTA1Yzk1MzUxNDVhMmM5YWZiNDU4ZjQzZDQyYjQ1Y2EwZmRjZTJhNzAiLAogICAgICIxODNlNjRmMzc2NzBkYzEzY2EwZDI4OTk1YTMwNTNmMzc0MDk1NGRkY2U0NDMyMWE0MWU0NjUzNGNmNDRlNjMyIgogICAgXSwKICAgICJ0aHJlc2hvbGQiOiAzCiAgIH0sCiAgICJ0aW1lc3RhbXAiOiB7CiAgICAia2V5aWRzIjogWwogICAgICIwYzg3NDMyYzNiZjA5ZmQ5OTE4OWZkYzMyZmE1ZWFlZGY0ZTRhNWZhYzdiYWI3M2ZhMDRhMmUwZmM2NGFmNmY1IgogICAgXSwKICAgICJ0aHJlc2hvbGQiOiAxLAogICAgIngtdHVmLW9uLWNpLWV4cGlyeS1wZXJpb2QiOiA3LAogICAgIngtdHVmLW9uLWNpLXNpZ25pbmctcGVyaW9kIjogNgogICB9CiAgfSwKICAic3BlY192ZXJzaW9uIjogIjEuMCIsCiAgInZlcnNpb24iOiAxMywKICAieC10dWYtb24tY2ktZXhwaXJ5LXBlcmlvZCI6IDE5NywKICAieC10dWYtb24tY2ktc2lnbmluZy1wZXJpb2QiOiA0NgogfQp9";
  }
});

// node_modules/@freedomofpress/sigstore-browser/dist/errors.js
var VerificationError = class _VerificationError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.name = "VerificationError";
    Object.setPrototypeOf(this, _VerificationError.prototype);
  }
};
var PolicyError = class _PolicyError extends VerificationError {
  constructor(message) {
    super("POLICY_ERROR", message);
    this.name = "PolicyError";
    Object.setPrototypeOf(this, _PolicyError.prototype);
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/x509/cert.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/interfaces.js
init_dist();
init_dist();
function parseValidityPeriod(validity) {
  if (typeof validity?.start !== "string" || validity.end !== void 0 && typeof validity.end !== "string") {
    throw new Error("Invalid authority validity period");
  }
  const start = new Date(validity.start);
  const end = validity.end === void 0 ? /* @__PURE__ */ new Date(864e13) : new Date(validity.end);
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || start > end) {
    throw new Error("Invalid authority validity period");
  }
  return { start, end };
}
var SigstoreRoots;
(function(SigstoreRoots2) {
  SigstoreRoots2["certificateAuthorities"] = "certificateAuthorities";
  SigstoreRoots2["ctlogs"] = "ctlogs";
  SigstoreRoots2["timestampAuthorities"] = "timestampAuthorities";
  SigstoreRoots2["tlogs"] = "tlogs";
})(SigstoreRoots || (SigstoreRoots = {}));
var SUPPORTED_HASH_ALGORITHMS = {
  "sha256": HashAlgorithms.SHA256,
  "sha384": HashAlgorithms.SHA384,
  "sha512": HashAlgorithms.SHA512,
  "SHA2_256": HashAlgorithms.SHA256,
  "SHA2_384": HashAlgorithms.SHA384,
  "SHA2_512": HashAlgorithms.SHA512
};
function getHashAlgorithm(algorithm) {
  const hashAlg = SUPPORTED_HASH_ALGORITHMS[algorithm];
  if (!hashAlg) {
    throw new Error(`Unsupported hash algorithm: ${algorithm}`);
  }
  return hashAlg;
}

// node_modules/@freedomofpress/sigstore-browser/dist/oid.js
var ECDSA_SIGNATURE_ALGOS = {
  "1.2.840.10045.4.3.1": "sha224",
  "1.2.840.10045.4.3.2": "sha256",
  "1.2.840.10045.4.3.3": "sha384",
  "1.2.840.10045.4.3.4": "sha512"
};
var RSA_SIGNATURE_ALGOS = {
  "1.2.840.113549.1.1.11": "sha256",
  // sha256WithRSAEncryption
  "1.2.840.113549.1.1.12": "sha384",
  // sha384WithRSAEncryption
  "1.2.840.113549.1.1.13": "sha512",
  // sha512WithRSAEncryption
  "1.2.840.113549.1.1.5": "sha1"
  // sha1WithRSAEncryption
};
var OID_RSASSA_PSS = "1.2.840.113549.1.1.10";
var SHA2_HASH_ALGOS = {
  "2.16.840.1.101.3.4.2.1": "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512"
};
var DEFAULT_HASH_ALGORITHM = "sha256";
var ECDSA_CURVE_NAMES = {
  "1.2.840.10045.3.1.7": "secp256r1",
  "1.3.132.0.34": "secp384r1",
  "1.3.132.0.35": "secp521r1"
};

// node_modules/@freedomofpress/sigstore-browser/dist/x509/ext.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/x509/sct.js
init_dist();
var SignedCertificateTimestamp = class _SignedCertificateTimestamp {
  constructor(options) {
    this.version = options.version;
    this.logID = options.logID;
    this.timestamp = options.timestamp;
    this.extensions = options.extensions;
    this.hashAlgorithm = options.hashAlgorithm;
    this.signatureAlgorithm = options.signatureAlgorithm;
    this.signature = options.signature;
  }
  get datetime() {
    return new Date(Number(readBigInt64BE(this.timestamp)));
  }
  // Returns the hash algorithm used to generate the SCT's signature.
  // https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.4.1
  get algorithm() {
    switch (this.hashAlgorithm) {
      /* istanbul ignore next */
      case 0:
        return "none";
      /* istanbul ignore next */
      case 1:
        return "md5";
      /* istanbul ignore next */
      case 2:
        return "sha1";
      /* istanbul ignore next */
      case 3:
        return "sha224";
      case 4:
        return "sha256";
      /* istanbul ignore next */
      case 5:
        return "sha384";
      /* istanbul ignore next */
      case 6:
        return "sha512";
      /* istanbul ignore next */
      default:
        return "unknown";
    }
  }
  async verify(preCert, key) {
    const stream = new ByteStream();
    stream.appendChar(this.version);
    stream.appendChar(0);
    stream.appendView(this.timestamp);
    stream.appendUint16(1);
    stream.appendView(preCert);
    stream.appendUint16(this.extensions.byteLength);
    if (this.extensions.byteLength > 0) {
      stream.appendView(this.extensions);
    }
    return await verifySignature(key, stream.buffer, this.signature, this.algorithm);
  }
  // Parses a SignedCertificateTimestamp from a buffer. SCTs are encoded using
  // TLS encoding which means the fields and lengths of most fields are
  // specified as part of the SCT and TLS specs.
  // https://www.rfc-editor.org/rfc/rfc6962#section-3.2
  // https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.4.1
  static parse(buf) {
    const stream = new ByteStream(buf);
    const version = stream.getUint8();
    if (version !== 0) {
      throw new Error(`Unsupported SCT version: ${version} (expected 0 for v1)`);
    }
    const logID = stream.getBlock(32);
    const timestamp = stream.getBlock(8);
    const extenstionLength = stream.getUint16();
    const extensions = stream.getBlock(extenstionLength);
    const hashAlgorithm = stream.getUint8();
    const signatureAlgorithm = stream.getUint8();
    const sigLength = stream.getUint16();
    const signature = stream.getBlock(sigLength);
    if (stream.position !== buf.length) {
      throw new Error("SCT buffer length mismatch");
    }
    return new _SignedCertificateTimestamp({
      version,
      logID,
      timestamp,
      extensions,
      hashAlgorithm,
      signatureAlgorithm,
      signature
    });
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/x509/ext.js
var X509Extension = class {
  constructor(asn1) {
    this.root = asn1;
  }
  get oid() {
    return this.root.subs[0].toOID();
  }
  get critical() {
    return this.root.subs.length === 3 ? this.root.subs[1].toBoolean() : false;
  }
  get value() {
    return this.extnValueObj.value;
  }
  get valueObj() {
    return this.extnValueObj;
  }
  get extnValueObj() {
    return this.root.subs[this.root.subs.length - 1];
  }
};
var X509BasicConstraintsExtension = class extends X509Extension {
  get isCA() {
    return this.sequence.subs[0]?.toBoolean() ?? false;
  }
  get pathLenConstraint() {
    return this.sequence.subs.length > 1 ? this.sequence.subs[1].toInteger() : void 0;
  }
  // The extnValue field contains a single sequence wrapping the isCA and
  // pathLenConstraint.
  get sequence() {
    return this.extnValueObj.subs[0];
  }
};
var X509KeyUsageExtension = class extends X509Extension {
  get digitalSignature() {
    return this.bitString[0] === 1;
  }
  get keyCertSign() {
    return this.bitString[5] === 1;
  }
  get crlSign() {
    return this.bitString[6] === 1;
  }
  // The extnValue field contains a single bit string which is a bit mask
  // indicating which key usages are enabled.
  get bitString() {
    return this.extnValueObj.subs[0].toBitString();
  }
};
var X509SubjectAlternativeNameExtension = class extends X509Extension {
  get rfc822Name() {
    const rfc822Name = this.findGeneralName(1)?.value;
    if (rfc822Name === void 0) {
      return void 0;
    } else {
      return Uint8ArrayToString(rfc822Name);
    }
  }
  get uri() {
    const uri = this.findGeneralName(6)?.value;
    if (uri === void 0) {
      return void 0;
    } else {
      return Uint8ArrayToString(uri);
    }
  }
  // Retrieve the value of an otherName with the given OID.
  otherName(oid) {
    const otherName = this.findGeneralName(0);
    if (otherName === void 0) {
      return void 0;
    }
    const otherNameOID = otherName.subs[0].toOID();
    if (otherNameOID !== oid) {
      return void 0;
    }
    const otherNameValue = otherName.subs[1];
    return Uint8ArrayToString(otherNameValue.subs[0].value);
  }
  findGeneralName(tag) {
    return this.generalNames.find((gn) => gn.tag.isContextSpecific(tag));
  }
  // The extnValue field contains a sequence of GeneralNames.
  get generalNames() {
    return this.extnValueObj.subs[0].subs;
  }
};
var X509AuthorityKeyIDExtension = class extends X509Extension {
  get keyIdentifier() {
    return this.findSequenceMember(0)?.value;
  }
  findSequenceMember(tag) {
    return this.sequence.subs.find((el) => el.tag.isContextSpecific(tag));
  }
  // The extnValue field contains a single sequence wrapping the keyIdentifier
  get sequence() {
    return this.extnValueObj.subs[0];
  }
};
var X509SubjectKeyIDExtension = class extends X509Extension {
  get keyIdentifier() {
    return this.extnValueObj.subs[0].value;
  }
};
var X509FulcioExtensionV1 = class extends X509Extension {
  get stringValue() {
    return Uint8ArrayToString(this.extnValueObj.value);
  }
};
var X509FulcioExtensionV2 = class extends X509Extension {
  get stringValue() {
    return Uint8ArrayToString(this.extnValueObj.subs[0].value);
  }
};
var X509FulcioIssuerV1 = class extends X509FulcioExtensionV1 {
  get issuer() {
    return this.stringValue;
  }
};
var X509GitHubWorkflowTriggerExtension = class extends X509FulcioExtensionV1 {
  get workflowTrigger() {
    return this.stringValue;
  }
};
var X509GitHubWorkflowSHAExtension = class extends X509FulcioExtensionV1 {
  get workflowSHA() {
    return this.stringValue;
  }
};
var X509GitHubWorkflowNameExtension = class extends X509FulcioExtensionV1 {
  get workflowName() {
    return this.stringValue;
  }
};
var X509GitHubWorkflowRepositoryExtension = class extends X509FulcioExtensionV1 {
  get workflowRepository() {
    return this.stringValue;
  }
};
var X509GitHubWorkflowRefExtension = class extends X509FulcioExtensionV1 {
  get workflowRef() {
    return this.stringValue;
  }
};
var X509FulcioIssuerV2 = class extends X509FulcioExtensionV2 {
  get issuer() {
    return this.stringValue;
  }
};
var X509BuildSignerURIExtension = class extends X509FulcioExtensionV2 {
  get buildSignerURI() {
    return this.stringValue;
  }
};
var X509BuildSignerDigestExtension = class extends X509FulcioExtensionV2 {
  get buildSignerDigest() {
    return this.stringValue;
  }
};
var X509RunnerEnvironmentExtension = class extends X509FulcioExtensionV2 {
  get runnerEnvironment() {
    return this.stringValue;
  }
};
var X509SourceRepositoryURIExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryURI() {
    return this.stringValue;
  }
};
var X509SourceRepositoryDigestExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryDigest() {
    return this.stringValue;
  }
};
var X509SourceRepositoryRefExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryRef() {
    return this.stringValue;
  }
};
var X509SourceRepositoryIdentifierExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryIdentifier() {
    return this.stringValue;
  }
};
var X509SourceRepositoryOwnerURIExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryOwnerURI() {
    return this.stringValue;
  }
};
var X509SourceRepositoryOwnerIdentifierExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryOwnerIdentifier() {
    return this.stringValue;
  }
};
var X509BuildConfigURIExtension = class extends X509FulcioExtensionV2 {
  get buildConfigURI() {
    return this.stringValue;
  }
};
var X509BuildConfigDigestExtension = class extends X509FulcioExtensionV2 {
  get buildConfigDigest() {
    return this.stringValue;
  }
};
var X509BuildTriggerExtension = class extends X509FulcioExtensionV2 {
  get buildTrigger() {
    return this.stringValue;
  }
};
var X509RunInvocationURIExtension = class extends X509FulcioExtensionV2 {
  get runInvocationURI() {
    return this.stringValue;
  }
};
var X509SourceRepositoryVisibilityExtension = class extends X509FulcioExtensionV2 {
  get sourceRepositoryVisibility() {
    return this.stringValue;
  }
};
var X509SCTExtension = class extends X509Extension {
  constructor(asn1) {
    super(asn1);
  }
  get signedCertificateTimestamps() {
    const buf = this.extnValueObj.subs[0].value;
    const stream = new ByteStream(buf);
    const end = stream.getUint16() + 2;
    const sctList = [];
    while (stream.position < end) {
      const sctLength = stream.getUint16();
      const sct = stream.getBlock(sctLength);
      sctList.push(SignedCertificateTimestamp.parse(sct));
    }
    if (stream.position !== end) {
      throw new Error("SCT list length does not match actual length");
    }
    return sctList;
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/x509/cert.js
var EXTENSION_OID_SUBJECT_KEY_ID = "2.5.29.14";
var EXTENSION_OID_KEY_USAGE = "2.5.29.15";
var EXTENSION_OID_SUBJECT_ALT_NAME = "2.5.29.17";
var EXTENSION_OID_BASIC_CONSTRAINTS = "2.5.29.19";
var EXTENSION_OID_AUTHORITY_KEY_ID = "2.5.29.35";
var EXTENSION_OID_SCT = "1.3.6.1.4.1.11129.2.4.2";
var DN_OID_COMMON_NAME = "2.5.4.3";
var DN_OID_COUNTRY = "2.5.4.6";
var DN_OID_LOCALITY = "2.5.4.7";
var DN_OID_STATE = "2.5.4.8";
var DN_OID_ORGANIZATION = "2.5.4.10";
var DN_OID_ORGANIZATIONAL_UNIT = "2.5.4.11";
var DN_OID_TO_NAME = {
  [DN_OID_COMMON_NAME]: "CN",
  [DN_OID_COUNTRY]: "C",
  [DN_OID_LOCALITY]: "L",
  [DN_OID_STATE]: "ST",
  [DN_OID_ORGANIZATION]: "O",
  [DN_OID_ORGANIZATIONAL_UNIT]: "OU"
};
var EXTENSION_OID_FULCIO_ISSUER_V1 = "1.3.6.1.4.1.57264.1.1";
var EXTENSION_OID_GITHUB_WORKFLOW_TRIGGER = "1.3.6.1.4.1.57264.1.2";
var EXTENSION_OID_GITHUB_WORKFLOW_SHA = "1.3.6.1.4.1.57264.1.3";
var EXTENSION_OID_GITHUB_WORKFLOW_NAME = "1.3.6.1.4.1.57264.1.4";
var EXTENSION_OID_GITHUB_WORKFLOW_REPOSITORY = "1.3.6.1.4.1.57264.1.5";
var EXTENSION_OID_GITHUB_WORKFLOW_REF = "1.3.6.1.4.1.57264.1.6";
var EXTENSION_OID_OTHERNAME = "1.3.6.1.4.1.57264.1.7";
var EXTENSION_OID_FULCIO_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8";
var EXTENSION_OID_BUILD_SIGNER_URI = "1.3.6.1.4.1.57264.1.9";
var EXTENSION_OID_BUILD_SIGNER_DIGEST = "1.3.6.1.4.1.57264.1.10";
var EXTENSION_OID_RUNNER_ENVIRONMENT = "1.3.6.1.4.1.57264.1.11";
var EXTENSION_OID_SOURCE_REPOSITORY_URI = "1.3.6.1.4.1.57264.1.12";
var EXTENSION_OID_SOURCE_REPOSITORY_DIGEST = "1.3.6.1.4.1.57264.1.13";
var EXTENSION_OID_SOURCE_REPOSITORY_REF = "1.3.6.1.4.1.57264.1.14";
var EXTENSION_OID_SOURCE_REPOSITORY_IDENTIFIER = "1.3.6.1.4.1.57264.1.15";
var EXTENSION_OID_SOURCE_REPOSITORY_OWNER_URI = "1.3.6.1.4.1.57264.1.16";
var EXTENSION_OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER = "1.3.6.1.4.1.57264.1.17";
var EXTENSION_OID_BUILD_CONFIG_URI = "1.3.6.1.4.1.57264.1.18";
var EXTENSION_OID_BUILD_CONFIG_DIGEST = "1.3.6.1.4.1.57264.1.19";
var EXTENSION_OID_BUILD_TRIGGER = "1.3.6.1.4.1.57264.1.20";
var EXTENSION_OID_RUN_INVOCATION_URI = "1.3.6.1.4.1.57264.1.21";
var EXTENSION_OID_SOURCE_REPOSITORY_VISIBILITY = "1.3.6.1.4.1.57264.1.22";
var X509Certificate = class _X509Certificate {
  constructor(asn1) {
    this.root = asn1;
  }
  static parse(cert) {
    const der = typeof cert === "string" ? toDER(cert) : cert;
    const asn1 = ASN1Obj.parseBuffer(der);
    return new _X509Certificate(asn1);
  }
  get tbsCertificate() {
    return this.tbsCertificateObj;
  }
  get version() {
    const ver = this.versionObj.subs[0].toInteger();
    return `v${(ver + BigInt(1)).toString()}`;
  }
  get serialNumber() {
    return this.serialNumberObj.value;
  }
  get notBefore() {
    return this.validityObj.subs[0].toDate();
  }
  get notAfter() {
    return this.validityObj.subs[1].toDate();
  }
  get issuer() {
    return this.issuerObj.value;
  }
  get subject() {
    return this.subjectObj.value;
  }
  /**
   * Returns the issuer distinguished name as a Map of attribute names to values.
   * Common attributes: CN (Common Name), O (Organization), L (Locality),
   * ST (State), C (Country), OU (Organizational Unit)
   */
  get issuerDN() {
    return this.parseDistinguishedName(this.issuerObj);
  }
  /**
   * Returns the subject distinguished name as a Map of attribute names to values.
   * Common attributes: CN (Common Name), O (Organization), L (Locality),
   * ST (State), C (Country), OU (Organizational Unit)
   */
  get subjectDN() {
    return this.parseDistinguishedName(this.subjectObj);
  }
  get publicKey() {
    return this.subjectPublicKeyInfoObj.toDER();
  }
  /**
   * Import the public key with a specific hash algorithm and signature scheme for RSA keys.
   * For ECDSA keys, both parameters are ignored.
   * @param hashAlg - Hash algorithm (e.g., "sha384") for RSA keys
   * @param usePss - If true, import as RSA-PSS key; if false, import as PKCS#1 v1.5
   */
  async getPublicKeyObj(hashAlg, usePss) {
    const publicKey = this.subjectPublicKeyInfoObj.toDER();
    const spki = ASN1Obj.parseBuffer(publicKey);
    const algorithmOID = spki.subs[0].subs[0].toOID();
    const isRsaKey = algorithmOID === "1.2.840.113549.1.1.1";
    const isRsaPssKey = algorithmOID === OID_RSASSA_PSS;
    if (isRsaPssKey) {
      throw new Error("RSA-PSS public keys (id-RSASSA-PSS OID) are not supported by WebCrypto. Only certificates with standard RSA keys (rsaEncryption OID) signed using RSA-PSS are supported.");
    }
    if (isRsaKey) {
      const hash = hashAlg || DEFAULT_HASH_ALGORITHM;
      const scheme = usePss ? hash : `PKCS1_${hash}`;
      return importKey(KeyTypes.RSA, scheme, Uint8ArrayToBase64(publicKey));
    } else {
      const curveOID = spki.subs[0].subs[1]?.toOID();
      const curve = ECDSA_CURVE_NAMES[curveOID];
      if (!curve) {
        throw new Error(`Unknown ECDSA curve OID: ${curveOID}`);
      }
      return importKey(KeyTypes.Ecdsa, curve, Uint8ArrayToBase64(publicKey));
    }
  }
  get publicKeyObj() {
    return this.getPublicKeyObj();
  }
  get signatureAlgorithm() {
    const oid = this.signatureAlgorithmObj.subs[0].toOID();
    return ECDSA_SIGNATURE_ALGOS[oid] || RSA_SIGNATURE_ALGOS[oid] || this.parseRsaPssHashAlgorithm();
  }
  get signatureAlgorithmOid() {
    return this.signatureAlgorithmObj.subs[0].toOID();
  }
  /**
   * Parse hash algorithm from RSA-PSS signature algorithm parameters.
   * RSA-PSS parameters are: SEQUENCE { hashAlgorithm, maskGenAlgorithm, saltLength, trailerField }
   */
  parseRsaPssHashAlgorithm() {
    const sigAlgOid = this.signatureAlgorithmObj.subs[0].toOID();
    if (sigAlgOid !== OID_RSASSA_PSS) {
      return "";
    }
    const params = this.signatureAlgorithmObj.subs[1];
    if (!params || params.subs.length === 0) {
      return DEFAULT_HASH_ALGORITHM;
    }
    const hashAlgWrapper = params.subs[0];
    if (hashAlgWrapper && hashAlgWrapper.subs.length > 0) {
      const hashAlgSeq = hashAlgWrapper.subs[0];
      if (hashAlgSeq && hashAlgSeq.subs.length > 0) {
        const hashOid = hashAlgSeq.subs[0].toOID();
        return SHA2_HASH_ALGOS[hashOid] || DEFAULT_HASH_ALGORITHM;
      }
    }
    return DEFAULT_HASH_ALGORITHM;
  }
  get signatureValue() {
    return this.signatureValueObj.value.subarray(1);
  }
  get subjectAltName() {
    const ext = this.extSubjectAltName;
    return ext?.uri || ext?.rfc822Name;
  }
  get extensions() {
    const extSeq = this.extensionsObj?.subs[0];
    return extSeq?.subs || /* istanbul ignore next */
    [];
  }
  get extKeyUsage() {
    const ext = this.findExtension(EXTENSION_OID_KEY_USAGE);
    return ext ? new X509KeyUsageExtension(ext) : void 0;
  }
  get extBasicConstraints() {
    const ext = this.findExtension(EXTENSION_OID_BASIC_CONSTRAINTS);
    return ext ? new X509BasicConstraintsExtension(ext) : void 0;
  }
  get extSubjectAltName() {
    const ext = this.findExtension(EXTENSION_OID_SUBJECT_ALT_NAME);
    return ext ? new X509SubjectAlternativeNameExtension(ext) : void 0;
  }
  get extAuthorityKeyID() {
    const ext = this.findExtension(EXTENSION_OID_AUTHORITY_KEY_ID);
    return ext ? new X509AuthorityKeyIDExtension(ext) : void 0;
  }
  get extSubjectKeyID() {
    const ext = this.findExtension(EXTENSION_OID_SUBJECT_KEY_ID);
    return ext ? new X509SubjectKeyIDExtension(ext) : (
      /* istanbul ignore next */
      void 0
    );
  }
  get extSCT() {
    const ext = this.findExtension(EXTENSION_OID_SCT);
    return ext ? new X509SCTExtension(ext) : void 0;
  }
  get extFulcioIssuerV1() {
    const ext = this.findExtension(EXTENSION_OID_FULCIO_ISSUER_V1);
    return ext ? new X509FulcioIssuerV1(ext) : void 0;
  }
  get extFulcioIssuerV2() {
    const ext = this.findExtension(EXTENSION_OID_FULCIO_ISSUER_V2);
    return ext ? new X509FulcioIssuerV2(ext) : void 0;
  }
  get extGitHubWorkflowTrigger() {
    const ext = this.findExtension(EXTENSION_OID_GITHUB_WORKFLOW_TRIGGER);
    return ext ? new X509GitHubWorkflowTriggerExtension(ext) : void 0;
  }
  get extGitHubWorkflowSHA() {
    const ext = this.findExtension(EXTENSION_OID_GITHUB_WORKFLOW_SHA);
    return ext ? new X509GitHubWorkflowSHAExtension(ext) : void 0;
  }
  get extGitHubWorkflowName() {
    const ext = this.findExtension(EXTENSION_OID_GITHUB_WORKFLOW_NAME);
    return ext ? new X509GitHubWorkflowNameExtension(ext) : void 0;
  }
  get extGitHubWorkflowRepository() {
    const ext = this.findExtension(EXTENSION_OID_GITHUB_WORKFLOW_REPOSITORY);
    return ext ? new X509GitHubWorkflowRepositoryExtension(ext) : void 0;
  }
  get extGitHubWorkflowRef() {
    const ext = this.findExtension(EXTENSION_OID_GITHUB_WORKFLOW_REF);
    return ext ? new X509GitHubWorkflowRefExtension(ext) : void 0;
  }
  get extBuildSignerURI() {
    const ext = this.findExtension(EXTENSION_OID_BUILD_SIGNER_URI);
    return ext ? new X509BuildSignerURIExtension(ext) : void 0;
  }
  get extBuildSignerDigest() {
    const ext = this.findExtension(EXTENSION_OID_BUILD_SIGNER_DIGEST);
    return ext ? new X509BuildSignerDigestExtension(ext) : void 0;
  }
  get extRunnerEnvironment() {
    const ext = this.findExtension(EXTENSION_OID_RUNNER_ENVIRONMENT);
    return ext ? new X509RunnerEnvironmentExtension(ext) : void 0;
  }
  get extSourceRepositoryURI() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_URI);
    return ext ? new X509SourceRepositoryURIExtension(ext) : void 0;
  }
  get extSourceRepositoryDigest() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_DIGEST);
    return ext ? new X509SourceRepositoryDigestExtension(ext) : void 0;
  }
  get extSourceRepositoryRef() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_REF);
    return ext ? new X509SourceRepositoryRefExtension(ext) : void 0;
  }
  get extSourceRepositoryIdentifier() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_IDENTIFIER);
    return ext ? new X509SourceRepositoryIdentifierExtension(ext) : void 0;
  }
  get extSourceRepositoryOwnerURI() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_OWNER_URI);
    return ext ? new X509SourceRepositoryOwnerURIExtension(ext) : void 0;
  }
  get extSourceRepositoryOwnerIdentifier() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER);
    return ext ? new X509SourceRepositoryOwnerIdentifierExtension(ext) : void 0;
  }
  get extBuildConfigURI() {
    const ext = this.findExtension(EXTENSION_OID_BUILD_CONFIG_URI);
    return ext ? new X509BuildConfigURIExtension(ext) : void 0;
  }
  get extBuildConfigDigest() {
    const ext = this.findExtension(EXTENSION_OID_BUILD_CONFIG_DIGEST);
    return ext ? new X509BuildConfigDigestExtension(ext) : void 0;
  }
  get extBuildTrigger() {
    const ext = this.findExtension(EXTENSION_OID_BUILD_TRIGGER);
    return ext ? new X509BuildTriggerExtension(ext) : void 0;
  }
  get extRunInvocationURI() {
    const ext = this.findExtension(EXTENSION_OID_RUN_INVOCATION_URI);
    return ext ? new X509RunInvocationURIExtension(ext) : void 0;
  }
  get extSourceRepositoryVisibility() {
    const ext = this.findExtension(EXTENSION_OID_SOURCE_REPOSITORY_VISIBILITY);
    return ext ? new X509SourceRepositoryVisibilityExtension(ext) : void 0;
  }
  get isCA() {
    const ca = this.extBasicConstraints?.isCA || false;
    if (this.extKeyUsage) {
      return ca && this.extKeyUsage.keyCertSign;
    }
    return ca;
  }
  extension(oid) {
    const ext = this.findExtension(oid);
    return ext ? new X509Extension(ext) : void 0;
  }
  async verify(issuerCertificate) {
    const sigAlgOID = this.signatureAlgorithmOid;
    const isRsaPss = sigAlgOID === OID_RSASSA_PSS;
    const hashAlg = isRsaPss ? this.parseRsaPssHashAlgorithm() : RSA_SIGNATURE_ALGOS[sigAlgOID] || ECDSA_SIGNATURE_ALGOS[sigAlgOID];
    const publicKeyObj = issuerCertificate ? await issuerCertificate.getPublicKeyObj(hashAlg, isRsaPss) : await this.getPublicKeyObj(hashAlg, isRsaPss);
    return await verifySignature(publicKeyObj, this.tbsCertificate.toDER(), this.signatureValue, this.signatureAlgorithm);
  }
  validForDate(date) {
    return this.notBefore <= date && date <= this.notAfter;
  }
  equals(other) {
    return uint8ArrayEqual(this.root.toDER(), other.root.toDER());
  }
  // Creates a copy of the certificate with a new buffer
  clone() {
    const der = this.root.toDER();
    const clone = new Uint8Array(der);
    return _X509Certificate.parse(clone);
  }
  findExtension(oid) {
    return this.extensions.find((ext) => ext.subs[0].toOID() === oid);
  }
  /////////////////////////////////////////////////////////////////////////////
  // The following properties use the documented x509 structure to locate the
  // desired ASN.1 object
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.1
  get tbsCertificateObj() {
    return this.root.subs[0];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.2
  get signatureAlgorithmObj() {
    return this.root.subs[1];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.1.3
  get signatureValueObj() {
    return this.root.subs[2];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.1
  get versionObj() {
    return this.tbsCertificateObj.subs[0];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.2
  get serialNumberObj() {
    return this.tbsCertificateObj.subs[1];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4
  get issuerObj() {
    return this.tbsCertificateObj.subs[3];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5
  get validityObj() {
    return this.tbsCertificateObj.subs[4];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.6
  get subjectObj() {
    return this.tbsCertificateObj.subs[5];
  }
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.7
  get subjectPublicKeyInfoObj() {
    return this.tbsCertificateObj.subs[6];
  }
  // Extensions can't be located by index because their position varies. Instead,
  // we need to find the extensions context specific tag
  // https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.9
  get extensionsObj() {
    return this.tbsCertificateObj.subs.find((sub) => sub.tag.isContextSpecific(3));
  }
  // Parse a Distinguished Name (issuer or subject) ASN1Obj into a Map
  // DN structure: SEQUENCE of SET of SEQUENCE (AttributeTypeAndValue)
  // Each AttributeTypeAndValue is [OID, value]
  parseDistinguishedName(dnObj) {
    const result = /* @__PURE__ */ new Map();
    for (const rdn of dnObj.subs) {
      for (const atv of rdn.subs) {
        if (atv.subs.length >= 2) {
          const oidObj = atv.subs[0];
          const valueObj = atv.subs[1];
          if (oidObj.tag.isOID()) {
            const oid = oidObj.toOID();
            const attrName = DN_OID_TO_NAME[oid];
            if (attrName) {
              const value = Uint8ArrayToString(valueObj.value);
              result.set(attrName, value);
            }
          }
        }
      }
    }
    return result;
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/policy.js
var GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";
var SingleX509ExtPolicyV1 = class {
  constructor(value) {
    this.expectedValue = value;
  }
  verify(cert) {
    const extValue = this.getExtensionValue(cert);
    if (extValue === void 0) {
      throw new PolicyError(`Certificate does not contain ${this.name} (${this.oid}) extension`);
    }
    if (extValue !== this.expectedValue) {
      throw new PolicyError(`Certificate's ${this.name} does not match (got '${extValue}', expected '${this.expectedValue}')`);
    }
  }
};
var SingleX509ExtPolicyV2 = class extends SingleX509ExtPolicyV1 {
};
var OIDCIssuer = class extends SingleX509ExtPolicyV1 {
  constructor() {
    super(...arguments);
    this.oid = EXTENSION_OID_FULCIO_ISSUER_V1;
    this.name = "OIDCIssuer";
  }
  getExtensionValue(cert) {
    return cert.extFulcioIssuerV1?.issuer;
  }
};
var OIDCIssuerV2 = class extends SingleX509ExtPolicyV2 {
  constructor() {
    super(...arguments);
    this.oid = EXTENSION_OID_FULCIO_ISSUER_V2;
    this.name = "OIDCIssuerV2";
  }
  getExtensionValue(cert) {
    return cert.extFulcioIssuerV2?.issuer;
  }
};
var AnyOf = class {
  constructor(children) {
    this.children = children;
  }
  async verify(cert) {
    for (const child of this.children) {
      try {
        await child.verify(cert);
        return;
      } catch {
      }
    }
    throw new PolicyError(`0 of ${this.children.length} policies succeeded`);
  }
};
var AllOf = class {
  constructor(children) {
    this.children = children;
  }
  async verify(cert) {
    if (this.children.length < 1) {
      throw new PolicyError("no child policies to verify");
    }
    for (const child of this.children) {
      await child.verify(cert);
    }
  }
};
var Identity = class {
  constructor(options) {
    this.identity = options.identity;
    this.issuerPolicy = options.issuer ? new OIDCIssuer(options.issuer) : null;
  }
  verify(cert) {
    if (this.issuerPolicy) {
      this.issuerPolicy.verify(cert);
    }
    const sanExt = cert.extSubjectAltName;
    if (!sanExt) {
      throw new PolicyError("Certificate does not contain SubjectAlternativeName extension");
    }
    const allSans = /* @__PURE__ */ new Set();
    if (sanExt.rfc822Name) {
      allSans.add(sanExt.rfc822Name);
    }
    if (sanExt.uri) {
      allSans.add(sanExt.uri);
    }
    const otherName = sanExt.otherName(EXTENSION_OID_OTHERNAME);
    if (otherName) {
      allSans.add(otherName);
    }
    if (!allSans.has(this.identity)) {
      throw new PolicyError(`Certificate's SANs do not match ${this.identity}; actual SANs: ${Array.from(allSans).join(", ")}`);
    }
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/sigstore.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/bundle.js
var isStr = (v) => typeof v === "string";
var MAX_BUNDLE_STRING_CHARS = 16 * 1024 * 1024;
function boundedStrings() {
  let total = 0;
  return (v) => {
    if (!isStr(v))
      return false;
    total += v.length;
    return total <= MAX_BUNDLE_STRING_CHARS;
  };
}
var isInt64 = (v) => isStr(v) && /^\d{1,19}$/.test(v) && BigInt(v) <= 9223372036854775807n;
var isObj = (v) => typeof v === "object" && v !== null;
function check(cond, what) {
  if (!cond)
    throw new Error(`Invalid bundle: ${what}`);
}
function checkTimestampVerificationData(data, isBoundedStr) {
  if (data == null)
    return;
  check(isObj(data), "timestampVerificationData");
  const ts = data.rfc3161Timestamps;
  check(ts === void 0 || Array.isArray(ts) && ts.length <= 32 && ts.every((t) => isObj(t) && isBoundedStr(t.signedTimestamp)), "rfc3161Timestamps");
}
function assertTimestampVerificationData(data) {
  checkTimestampVerificationData(data, boundedStrings());
}
function assertBundle(b) {
  const isBoundedStr = boundedStrings();
  check(isObj(b) && isBoundedStr(b.mediaType) && isObj(b.verificationMaterial), "missing mediaType or verificationMaterial");
  const vm = b.verificationMaterial;
  const certs = vm.certificate ? [vm.certificate] : vm.x509CertificateChain?.certificates;
  check(Array.isArray(certs) && certs.length > 0 && certs.length <= 32 && certs.every((c) => isObj(c) && isBoundedStr(c.rawBytes)), "certificate");
  check(Array.isArray(vm.tlogEntries) && vm.tlogEntries.length > 0 && vm.tlogEntries.length <= 32, "tlogEntries");
  for (const e of vm.tlogEntries) {
    check(isObj(e) && isInt64(e.logIndex) && isBoundedStr(e.logId?.keyId) && isBoundedStr(e.canonicalizedBody), "tlog entry");
    check(isBoundedStr(e.kindVersion?.kind) && isBoundedStr(e.kindVersion?.version), "tlog entry kindVersion");
    check(e.integratedTime == null || isInt64(e.integratedTime) && Number.isFinite(new Date(Number(e.integratedTime) * 1e3).getTime()), "tlog entry integratedTime");
    const set = e.inclusionPromise?.signedEntryTimestamp;
    check(e.inclusionPromise === void 0 || isBoundedStr(set) && set !== "" && isInt64(e.integratedTime) && Number.isSafeInteger(Number(e.logIndex)), "inclusion promise");
    const p = e.inclusionProof;
    check(p === void 0 || isObj(p) && isInt64(p.logIndex) && isInt64(p.treeSize) && isBoundedStr(p.rootHash) && Array.isArray(p.hashes) && p.hashes.length <= 63 && p.hashes.every(isBoundedStr) && isBoundedStr(p.checkpoint?.envelope), "inclusion proof");
  }
  checkTimestampVerificationData(vm.timestampVerificationData, isBoundedStr);
  const { messageSignature: ms, dsseEnvelope: env } = b;
  check(ms === void 0 !== (env === void 0), "exactly one of messageSignature or dsseEnvelope");
  if (ms !== void 0) {
    check(isObj(ms) && isBoundedStr(ms.signature) && isBoundedStr(ms.messageDigest?.algorithm) && isBoundedStr(ms.messageDigest?.digest), "messageSignature");
  } else {
    check(isObj(env) && isBoundedStr(env.payload) && isBoundedStr(env.payloadType), "dsseEnvelope");
    check(Array.isArray(env.signatures) && env.signatures.length === 1 && isBoundedStr(env.signatures[0]?.sig), "dsseEnvelope must have exactly one signature");
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/dsse.js
init_dist();
var PAE_PREFIX = "DSSEv1";
function preAuthEncoding(payloadType, payload) {
  const prefix = [
    PAE_PREFIX,
    payloadType.length,
    payloadType,
    payload.length,
    ""
  ].join(" ");
  const prefixBuffer = stringToUint8Array(prefix);
  for (let i = 0; i < prefixBuffer.length; i++) {
    if (prefixBuffer[i] > 127) {
      throw new Error(`Invalid non-ASCII character in PAE prefix at position ${i}`);
    }
  }
  return concatBytes(prefixBuffer, payload);
}

// node_modules/@freedomofpress/sigstore-browser/dist/timestamp/tsa.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/rfc3161/timestamp.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/rfc3161/error.js
var RFC3161TimestampVerificationError = class extends Error {
};

// node_modules/@freedomofpress/sigstore-browser/dist/rfc3161/tstinfo.js
init_dist();
var TSTInfo = class {
  constructor(asn1) {
    this.root = asn1;
  }
  get version() {
    return this.root.subs[0].toInteger();
  }
  get genTime() {
    return this.root.subs[4].toDate();
  }
  get messageImprintHashAlgorithm() {
    const oid = this.messageImprintObj.subs[0].subs[0].toOID();
    const algo = SHA2_HASH_ALGOS[oid];
    if (!algo) {
      throw new Error(`Unknown message imprint hash algorithm OID: ${oid}`);
    }
    return algo;
  }
  get messageImprintHashedMessage() {
    return this.messageImprintObj.subs[1].value;
  }
  get raw() {
    return this.root.toDER();
  }
  async verify(data) {
    const hashAlg = this.messageImprintHashAlgorithm;
    const hashAlgName = hashAlg === "sha256" ? HashAlgorithms.SHA256 : hashAlg === "sha384" ? HashAlgorithms.SHA384 : hashAlg === "sha512" ? HashAlgorithms.SHA512 : hashAlg;
    if (!uint8ArrayEqual(await digest(hashAlgName, data), this.messageImprintHashedMessage)) {
      throw new RFC3161TimestampVerificationError("message imprint does not match artifact");
    }
  }
  // https://www.rfc-editor.org/rfc/rfc3161#section-2.4.2
  get messageImprintObj() {
    return this.root.subs[2];
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/rfc3161/timestamp.js
var OID_PKCS9_CONTENT_TYPE_SIGNED_DATA = "1.2.840.113549.1.7.2";
var OID_PKCS9_CONTENT_TYPE_TSTINFO = "1.2.840.113549.1.9.16.1.4";
var OID_PKCS9_MESSAGE_DIGEST_KEY = "1.2.840.113549.1.9.4";
var RFC3161Timestamp = class _RFC3161Timestamp {
  constructor(asn1) {
    this.root = asn1;
  }
  static parse(der) {
    const asn1 = ASN1Obj.parseBuffer(der);
    return new _RFC3161Timestamp(asn1);
  }
  get status() {
    return this.pkiStatusInfoObj.subs[0].toInteger();
  }
  get contentType() {
    return this.contentTypeObj.toOID();
  }
  get eContentType() {
    return this.eContentTypeObj.toOID();
  }
  get signingTime() {
    return this.tstInfo.genTime;
  }
  get signerIssuer() {
    return this.signerSidObj.subs[0].value;
  }
  get signerSerialNumber() {
    return this.signerSidObj.subs[1].value;
  }
  get signerDigestAlgorithm() {
    const oid = this.signerDigestAlgorithmObj.subs[0].toOID();
    const algo = SHA2_HASH_ALGOS[oid];
    if (!algo) {
      throw new Error(`Unknown digest algorithm OID: ${oid}`);
    }
    return algo;
  }
  get signatureAlgorithm() {
    const oid = this.signatureAlgorithmObj.subs[0].toOID();
    const algo = ECDSA_SIGNATURE_ALGOS[oid] || RSA_SIGNATURE_ALGOS[oid];
    return algo;
  }
  get signatureValue() {
    return this.signatureValueObj.value;
  }
  get tstInfo() {
    return new TSTInfo(this.eContentObj.subs[0].subs[0]);
  }
  async verify(data, publicKey) {
    if (!this.timeStampTokenObj) {
      throw new RFC3161TimestampVerificationError("timeStampToken is missing");
    }
    if (this.contentType !== OID_PKCS9_CONTENT_TYPE_SIGNED_DATA) {
      throw new RFC3161TimestampVerificationError(`incorrect content type: ${this.contentType}`);
    }
    if (this.eContentType !== OID_PKCS9_CONTENT_TYPE_TSTINFO) {
      throw new RFC3161TimestampVerificationError(`incorrect encapsulated content type: ${this.eContentType}`);
    }
    await this.tstInfo.verify(data);
    await this.verifyMessageDigest();
    await this.verifySignature(publicKey);
  }
  async verifyMessageDigest() {
    const hashAlg = this.signerDigestAlgorithm;
    const hashAlgName = hashAlg === "sha256" ? HashAlgorithms.SHA256 : hashAlg === "sha384" ? HashAlgorithms.SHA384 : hashAlg === "sha512" ? HashAlgorithms.SHA512 : hashAlg;
    const tstInfoDigest = await digest(hashAlgName, this.tstInfo.raw);
    const expectedDigest = this.messageDigestAttributeObj.subs[1].subs[0].value;
    if (!uint8ArrayEqual(tstInfoDigest, expectedDigest)) {
      throw new RFC3161TimestampVerificationError("signed data does not match tstInfo");
    }
  }
  async verifySignature(key) {
    const signedAttrs = this.signedAttrsObj.toDER();
    signedAttrs[0] = 49;
    const oid = this.signatureAlgorithmObj.subs[0].toOID();
    const algo = ECDSA_SIGNATURE_ALGOS[oid] || RSA_SIGNATURE_ALGOS[oid];
    if (!algo) {
      throw new RFC3161TimestampVerificationError(`Unsupported signature algorithm OID: ${oid}`);
    }
    const verified = await verifySignature(key, signedAttrs, this.signatureValue, algo);
    if (!verified) {
      throw new RFC3161TimestampVerificationError("signature verification failed");
    }
  }
  // https://www.rfc-editor.org/rfc/rfc3161#section-2.4.2
  get pkiStatusInfoObj() {
    return this.root.subs[0];
  }
  // https://www.rfc-editor.org/rfc/rfc3161#section-2.4.2
  get timeStampTokenObj() {
    return this.root.subs[1];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-3
  get contentTypeObj() {
    return this.timeStampTokenObj.subs[0];
  }
  // https://www.rfc-editor.org/rfc/rfc5652#section-3
  get signedDataObj() {
    const obj = this.timeStampTokenObj.subs.find((sub) => sub.tag.isContextSpecific(0));
    if (!obj) {
      throw new RFC3161TimestampVerificationError("Missing timeStampTokenObj sub.");
    }
    return obj.subs[0];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.1
  get encapContentInfoObj() {
    return this.signedDataObj.subs[2];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.1
  get signerInfosObj() {
    const sd = this.signedDataObj;
    return sd.subs[sd.subs.length - 1];
  }
  // https://www.rfc-editor.org/rfc/rfc5652#section-5.1
  get signerInfoObj() {
    return this.signerInfosObj.subs[0];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.2
  get eContentTypeObj() {
    return this.encapContentInfoObj.subs[0];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.2
  get eContentObj() {
    return this.encapContentInfoObj.subs[1];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get signedAttrsObj() {
    const signedAttrs = this.signerInfoObj.subs.find((sub) => sub.tag.isContextSpecific(0));
    if (!signedAttrs) {
      throw new RFC3161TimestampVerificationError("Missing signedAttrsObj.");
    }
    return signedAttrs;
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get messageDigestAttributeObj() {
    const messageDigest = this.signedAttrsObj.subs.find((sub) => sub.subs[0].tag.isOID() && sub.subs[0].toOID() === OID_PKCS9_MESSAGE_DIGEST_KEY);
    if (!messageDigest) {
      throw new RFC3161TimestampVerificationError("Missing messageDigest.");
    }
    return messageDigest;
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get signerSidObj() {
    return this.signerInfoObj.subs[1];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get signerDigestAlgorithmObj() {
    return this.signerInfoObj.subs[2];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get signatureAlgorithmObj() {
    return this.signerInfoObj.subs[4];
  }
  // https://datatracker.ietf.org/doc/html/rfc5652#section-5.3
  get signatureValueObj() {
    return this.signerInfoObj.subs[5];
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/x509/chain.js
init_dist();
var CertificateChainVerifier = class {
  constructor(opts) {
    this.untrustedCert = opts.untrustedCert;
    this.trustedCerts = opts.trustedCerts;
    this.localCerts = dedupeCertificates([
      ...opts.trustedCerts,
      opts.untrustedCert
    ]);
    this.timestamp = opts.timestamp;
  }
  async verify() {
    const certificatePath = await this.sort();
    this.checkPath(certificatePath);
    const validForDate = certificatePath.every((cert) => cert.validForDate(this.timestamp));
    if (!validForDate) {
      throw new Error("certificate is not valid or expired at the specified date");
    }
    return certificatePath;
  }
  async sort() {
    const leafCert = this.untrustedCert;
    let paths = await this.buildPaths(leafCert);
    paths = paths.filter((path2) => path2.some((cert) => this.trustedCerts.includes(cert)));
    if (paths.length === 0) {
      throw new Error("no trusted certificate path found");
    }
    const path = paths.reduce((prev, curr) => prev.length < curr.length ? prev : curr);
    return [leafCert, ...path].slice(0, -1);
  }
  async buildPaths(certificate) {
    const paths = [];
    const issuers = await this.findIssuer(certificate);
    if (issuers.length === 0) {
      throw new Error("no valid certificate path found");
    }
    for (let i = 0; i < issuers.length; i++) {
      const issuer = issuers[i];
      if (issuer.equals(certificate)) {
        paths.push([certificate]);
        continue;
      }
      const subPaths = await this.buildPaths(issuer);
      for (let j = 0; j < subPaths.length; j++) {
        paths.push([issuer, ...subPaths[j]]);
      }
    }
    return paths;
  }
  async findIssuer(certificate) {
    const issuers = [];
    let keyIdentifier;
    if (uint8ArrayEqual(certificate.subject, certificate.issuer)) {
      if (await certificate.verify()) {
        return [certificate];
      }
    }
    if (certificate.extAuthorityKeyID) {
      keyIdentifier = certificate.extAuthorityKeyID.keyIdentifier;
    }
    this.localCerts.forEach((possibleIssuer) => {
      if (keyIdentifier) {
        if (possibleIssuer.extSubjectKeyID) {
          if (uint8ArrayEqual(possibleIssuer.extSubjectKeyID.keyIdentifier, keyIdentifier)) {
            issuers.push(possibleIssuer);
          }
          return;
        }
      }
      if (uint8ArrayEqual(possibleIssuer.subject, certificate.issuer)) {
        issuers.push(possibleIssuer);
      }
    });
    const verifiedIssuers = [];
    for (const issuer of issuers) {
      try {
        if (await certificate.verify(issuer)) {
          verifiedIssuers.push(issuer);
        }
      } catch {
      }
    }
    return verifiedIssuers;
  }
  checkPath(path) {
    if (path.length < 1) {
      throw new Error("certificate chain must contain at least one certificate");
    }
    const validCAs = path.slice(1).every((cert) => cert.isCA);
    if (!validCAs) {
      throw new Error("intermediate certificate is not a CA");
    }
    for (let i = path.length - 2; i >= 0; i--) {
      if (!uint8ArrayEqual(path[i].issuer, path[i + 1].subject)) {
        throw new Error("incorrect certificate name chaining");
      }
    }
    for (let i = 0; i < path.length; i++) {
      const cert = path[i];
      if (cert.extBasicConstraints?.isCA) {
        const pathLength = cert.extBasicConstraints.pathLenConstraint;
        if (pathLength !== void 0 && pathLength < BigInt(i - 1)) {
          throw new Error("path length constraint exceeded");
        }
      }
    }
  }
};
function dedupeCertificates(certs) {
  for (let i = 0; i < certs.length; i++) {
    for (let j = i + 1; j < certs.length; j++) {
      if (certs[i].equals(certs[j])) {
        certs.splice(j, 1);
        j--;
      }
    }
  }
  return certs;
}

// node_modules/@freedomofpress/sigstore-browser/dist/timestamp/tsa.js
async function verifyTimestamp(timestamp, data, timestampAuthorities) {
  const signingTime = timestamp.signingTime;
  let validAuthorities = filterCertAuthorities(timestampAuthorities, signingTime);
  validAuthorities = filterCAsBySerialAndIssuer(validAuthorities, {
    serialNumber: timestamp.signerSerialNumber,
    issuer: timestamp.signerIssuer
  });
  const verificationResults = await Promise.allSettled(validAuthorities.map((ca2) => verifyTimestampForCA(timestamp, data, ca2)));
  const verified = verificationResults.findIndex((result) => result.status === "fulfilled");
  if (verified < 0) {
    const errors = verificationResults.filter((r) => r.status === "rejected").map((r) => r.reason?.message || "Unknown error");
    throw new Error(`Timestamp could not be verified against any trusted authority. Errors: ${errors.join(", ")}`);
  }
  const ca = validAuthorities[verified];
  return { signingTime, operator: ca.operator || "" };
}
function filterCertAuthorities(authorities, validAt) {
  return authorities.filter((ca) => {
    const { start, end } = parseValidityPeriod(ca.validFor);
    return start <= validAt && validAt <= end;
  });
}
function filterCAsBySerialAndIssuer(timestampAuthorities, criteria) {
  return timestampAuthorities.filter((ca) => {
    if (!ca.certChain || ca.certChain.certificates.length === 0) {
      return false;
    }
    const leafCert = X509Certificate.parse(base64ToUint8Array(ca.certChain.certificates[0].rawBytes));
    return uint8ArrayEqual(leafCert.serialNumber, criteria.serialNumber) && uint8ArrayEqual(leafCert.issuer, criteria.issuer);
  });
}
async function verifyTimestampForCA(timestamp, data, ca) {
  if (!ca.certChain || ca.certChain.certificates.length === 0) {
    throw new Error("Certificate authority missing certificate chain");
  }
  const leafCert = X509Certificate.parse(base64ToUint8Array(ca.certChain.certificates[0].rawBytes));
  const signingTime = timestamp.signingTime;
  const trustedCerts = ca.certChain.certificates.slice(1).map((cert) => X509Certificate.parse(base64ToUint8Array(cert.rawBytes)));
  try {
    const verifier = new CertificateChainVerifier({
      untrustedCert: leafCert,
      trustedCerts,
      timestamp: signingTime
    });
    await verifier.verify();
  } catch (e) {
    throw new Error(`TSA certificate chain verification failed: ${e instanceof Error ? e.message : String(e)}`);
  }
  const publicKey = await leafCert.publicKeyObj;
  await timestamp.verify(data, publicKey);
}
async function verifyBundleTimestamp(timestampData, signature, timestampAuthorities) {
  assertTimestampVerificationData(timestampData);
  if (!timestampData?.rfc3161Timestamps?.length) {
    return [];
  }
  const verifiedResults = [];
  for (const tsData of timestampData.rfc3161Timestamps) {
    const timestampBytes = base64ToUint8Array(tsData.signedTimestamp);
    const timestamp = RFC3161Timestamp.parse(timestampBytes);
    verifiedResults.push({
      ...await verifyTimestamp(timestamp, signature, timestampAuthorities),
      signerSerialNumber: Array.from(timestamp.signerSerialNumber).join(",")
    });
  }
  for (let i = 0; i < verifiedResults.length; i++) {
    for (let j = i + 1; j < verifiedResults.length; j++) {
      if (verifiedResults[i].signingTime.getTime() === verifiedResults[j].signingTime.getTime() && verifiedResults[i].signerSerialNumber === verifiedResults[j].signerSerialNumber) {
        throw new Error("Duplicate TSA timestamp detected");
      }
    }
  }
  return verifiedResults;
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/body.js
init_dist();

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/dsse.js
init_dist();
async function verifyDSSEBody(entry, bundle, cert) {
  const dsseEntry = entry;
  switch (dsseEntry.apiVersion) {
    case "0.0.1":
      return verifyDSSE001Body(dsseEntry, bundle, cert);
    case "0.0.2":
      return verifyDSSE002Body(dsseEntry, bundle, cert);
    default:
      throw new Error(`Unsupported dsse version: ${dsseEntry.apiVersion}`);
  }
}
async function verifyDSSE001Body(entry, bundle, cert) {
  if (!bundle.dsseEnvelope) {
    throw new Error("Bundle missing dsseEnvelope for DSSE entry");
  }
  if (!entry.spec.signatures || entry.spec.signatures.length !== 1) {
    throw new Error("DSSE entry must have exactly one signature");
  }
  assertLoggedCertificate(cert, entry.spec.signatures[0].verifier, true);
  const tlogSig = entry.spec.signatures[0].signature;
  const tlogSigBytes = base64ToUint8Array(tlogSig);
  if (bundle.dsseEnvelope.signatures.length === 0) {
    throw new Error("Bundle DSSE envelope missing signatures");
  }
  const bundleSigBytes = base64ToUint8Array(bundle.dsseEnvelope.signatures[0].sig);
  if (!uint8ArrayEqual(tlogSigBytes, bundleSigBytes)) {
    throw new Error("DSSE signature mismatch between TLog entry and bundle");
  }
  if (!entry.spec.payloadHash?.value || !entry.spec.payloadHash?.algorithm) {
    throw new Error("DSSE entry missing payloadHash or algorithm");
  }
  const hashAlg = getHashAlgorithm(entry.spec.payloadHash.algorithm);
  const tlogHashBytes = hexToUint8Array(entry.spec.payloadHash.value);
  const payloadBytes = base64ToUint8Array(bundle.dsseEnvelope.payload);
  const bundleHashBytes = await digest(hashAlg, payloadBytes);
  if (!uint8ArrayEqual(tlogHashBytes, bundleHashBytes)) {
    throw new Error("DSSE payload hash mismatch between TLog entry and bundle");
  }
}
async function verifyDSSE002Body(entry, bundle, cert) {
  if (!bundle.dsseEnvelope) {
    throw new Error("Bundle missing dsseEnvelope for DSSE v0.0.2 entry");
  }
  const spec = entry.spec.dsseV002;
  if (!spec) {
    throw new Error("DSSE v0.0.2 entry missing dsseV002 spec");
  }
  if (!spec.signatures || spec.signatures.length !== 1) {
    throw new Error("DSSE v0.0.2 entry must have exactly one signature");
  }
  assertLoggedCertificate(cert, spec.signatures[0].verifier?.x509Certificate?.rawBytes, false);
  const tlogSig = spec.signatures[0].content;
  if (typeof tlogSig !== "string") {
    throw new Error("DSSE v0.0.2 entry signature missing content");
  }
  const tlogSigBytes = base64ToUint8Array(tlogSig);
  if (bundle.dsseEnvelope.signatures.length === 0) {
    throw new Error("Bundle DSSE envelope missing signatures");
  }
  const bundleSigBytes = base64ToUint8Array(bundle.dsseEnvelope.signatures[0].sig);
  if (!uint8ArrayEqual(tlogSigBytes, bundleSigBytes)) {
    throw new Error("DSSE signature mismatch between TLog entry and bundle (v0.0.2)");
  }
  if (!spec.payloadHash?.digest || !spec.payloadHash?.algorithm) {
    throw new Error("DSSE v0.0.2 entry missing payloadHash or algorithm");
  }
  const hashAlg = getHashAlgorithm(spec.payloadHash.algorithm);
  const tlogHashBytes = base64ToUint8Array(spec.payloadHash.digest);
  const payloadBytes = base64ToUint8Array(bundle.dsseEnvelope.payload);
  const bundleHashBytes = await digest(hashAlg, payloadBytes);
  if (!uint8ArrayEqual(tlogHashBytes, bundleHashBytes)) {
    throw new Error("DSSE payload hash mismatch between TLog entry and bundle (v0.0.2)");
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/hashedrekord.js
init_dist();
async function verifyHashedRekordBody(entry, bundle, cert) {
  const hashedRekordEntry = entry;
  switch (hashedRekordEntry.apiVersion) {
    case "0.0.1":
      return verifyHashedRekordV001Body(hashedRekordEntry, bundle, cert);
    case "0.0.2":
      return verifyHashedRekordV002Body(hashedRekordEntry, bundle, cert);
    default:
      throw new Error(`Unsupported hashedrekord version: ${hashedRekordEntry.apiVersion}`);
  }
}
function verifyHashedRekordV001Body(entry, bundle, cert) {
  const spec = entry.spec;
  if (!bundle.messageSignature) {
    throw new Error("Bundle missing messageSignature for hashedrekord entry");
  }
  assertLoggedCertificate(cert, spec.signature?.publicKey?.content, true);
  const tlogSig = spec.signature.content || "";
  const tlogSigBytes = base64ToUint8Array(tlogSig);
  const bundleSigBytes = base64ToUint8Array(bundle.messageSignature.signature);
  if (!uint8ArrayEqual(tlogSigBytes, bundleSigBytes)) {
    throw new Error("Signature mismatch between TLog entry and bundle");
  }
  const tlogDigest = spec.data.hash?.value || "";
  const tlogDigestBytes = hexToUint8Array(tlogDigest);
  const bundleDigestBytes = base64ToUint8Array(bundle.messageSignature.messageDigest.digest);
  if (!uint8ArrayEqual(tlogDigestBytes, bundleDigestBytes)) {
    throw new Error("Digest mismatch between TLog entry and bundle");
  }
}
async function verifyHashedRekordV002Body(entry, bundle, cert) {
  const spec = entry.spec.hashedRekordV002;
  assertLoggedCertificate(cert, spec?.signature?.verifier?.x509Certificate?.rawBytes, false);
  let bundleSigB64;
  let bundleDigestBytes;
  if (bundle.messageSignature) {
    bundleSigB64 = bundle.messageSignature.signature;
    bundleDigestBytes = base64ToUint8Array(bundle.messageSignature.messageDigest.digest);
  } else if (bundle.dsseEnvelope) {
    const env = bundle.dsseEnvelope;
    bundleSigB64 = env.signatures[0].sig;
    const pae = preAuthEncoding(env.payloadType, base64ToUint8Array(env.payload));
    bundleDigestBytes = await digest(getHashAlgorithm(spec.data.algorithm), pae);
  } else {
    throw new Error("Bundle missing messageSignature or dsseEnvelope for hashedrekord v0.0.2 entry");
  }
  const tlogSigBytes = base64ToUint8Array(spec.signature.content || "");
  if (!uint8ArrayEqual(tlogSigBytes, base64ToUint8Array(bundleSigB64))) {
    throw new Error("Signature mismatch between TLog entry and bundle (v0.0.2)");
  }
  const tlogDigestBytes = base64ToUint8Array(spec.data.digest || "");
  if (!uint8ArrayEqual(tlogDigestBytes, bundleDigestBytes)) {
    throw new Error("Digest mismatch between TLog entry and bundle (v0.0.2)");
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/intoto.js
init_dist();
async function verifyIntotoBody(entry, bundle, cert) {
  const intotoEntry = entry;
  if (intotoEntry.apiVersion !== "0.0.2") {
    throw new Error(`Unsupported intoto version: ${intotoEntry.apiVersion}`);
  }
  if (!bundle.dsseEnvelope) {
    throw new Error("Bundle missing dsseEnvelope for intoto entry");
  }
  const tlogEnvelope = intotoEntry.spec.content.envelope;
  if (!tlogEnvelope.signatures || tlogEnvelope.signatures.length !== 1) {
    throw new Error("Intoto entry must have exactly one signature");
  }
  assertLoggedCertificate(cert, tlogEnvelope.signatures[0].publicKey, true);
  const tlogSigBase64 = tlogEnvelope.signatures[0].sig;
  const tlogSigDecoded = base64Decode(tlogSigBase64);
  const tlogSigBytes = base64ToUint8Array(tlogSigDecoded);
  if (bundle.dsseEnvelope.signatures.length === 0) {
    throw new Error("Bundle DSSE envelope missing signatures");
  }
  const bundleSigBytes = base64ToUint8Array(bundle.dsseEnvelope.signatures[0].sig);
  if (!uint8ArrayEqual(tlogSigBytes, bundleSigBytes)) {
    throw new Error("Intoto signature mismatch between TLog entry and bundle");
  }
  if (intotoEntry.spec.content.payloadHash) {
    if (!intotoEntry.spec.content.payloadHash.algorithm) {
      throw new Error("Intoto entry missing payloadHash algorithm");
    }
    const hashAlg = getHashAlgorithm(intotoEntry.spec.content.payloadHash.algorithm);
    const tlogHashBytes = hexToUint8Array(intotoEntry.spec.content.payloadHash.value);
    const payloadBytes = base64ToUint8Array(bundle.dsseEnvelope.payload);
    const bundleHashBytes = await digest(hashAlg, payloadBytes);
    if (!uint8ArrayEqual(tlogHashBytes, bundleHashBytes)) {
      throw new Error("Intoto payload hash mismatch between TLog entry and bundle");
    }
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/body.js
async function verifyTLogBody(entry, bundle, cert) {
  const rekorEntry = parseCanonicalBody(entry);
  const { kind, version } = entry.kindVersion;
  if (kind !== rekorEntry.kind || version !== rekorEntry.apiVersion) {
    throw new Error(`kind/version mismatch - expected: ${kind}/${version}, received: ${rekorEntry.kind}/${rekorEntry.apiVersion}`);
  }
  switch (rekorEntry.kind) {
    case "hashedrekord":
      return verifyHashedRekordBody(rekorEntry, bundle, cert);
    case "dsse":
      return verifyDSSEBody(rekorEntry, bundle, cert);
    case "intoto":
      return verifyIntotoBody(rekorEntry, bundle, cert);
    default:
      throw new Error(`Unsupported TLog entry kind: ${rekorEntry.kind}`);
  }
}
function assertLoggedCertificate(cert, encoded, pem) {
  if (typeof encoded !== "string" || encoded === "") {
    throw new Error("TLog entry does not record the signing certificate");
  }
  const bytes = base64ToUint8Array(encoded);
  const logged = X509Certificate.parse(pem ? Uint8ArrayToString(bytes) : bytes);
  if (!cert.equals(logged)) {
    throw new Error("Certificate in TLog entry does not match the signing certificate");
  }
}
function parseCanonicalBody(entry) {
  try {
    const decodedBody = base64Decode(entry.canonicalizedBody);
    const rekorEntry = JSON.parse(decodedBody);
    if (!rekorEntry.apiVersion || !rekorEntry.kind || !rekorEntry.spec) {
      throw new Error("Invalid Rekor entry structure");
    }
    return rekorEntry;
  } catch (error) {
    throw new Error(`Failed to parse canonicalized body: ${error instanceof Error ? error.message : String(error)}`);
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/checkpoint.js
init_dist();
var CHECKPOINT_SEPARATOR = "\n\n";
var SIGNATURE_REGEX = /\u2014 (\S+) (\S+)\n/g;
var SignedNote = class _SignedNote {
  constructor(note, signatures) {
    this.note = note;
    this.signatures = signatures;
  }
  static fromString(envelope) {
    if (!envelope.includes(CHECKPOINT_SEPARATOR)) {
      throw new Error("Missing checkpoint separator");
    }
    const split = envelope.indexOf(CHECKPOINT_SEPARATOR);
    const header = envelope.slice(0, split + 1);
    const data = envelope.slice(split + CHECKPOINT_SEPARATOR.length);
    const matches = data.matchAll(SIGNATURE_REGEX);
    const signatures = [];
    for (const match of matches) {
      const [, name, signature] = match;
      const sigBytes = base64ToUint8Array(signature);
      if (sigBytes.length < 5) {
        throw new Error("Malformed checkpoint signature");
      }
      signatures.push({
        name,
        keyHint: sigBytes.subarray(0, 4),
        signature: sigBytes.subarray(4)
      });
    }
    if (signatures.length === 0) {
      throw new Error("No signatures found in checkpoint");
    }
    return new _SignedNote(header, signatures);
  }
};
var LogCheckpoint = class _LogCheckpoint {
  constructor(origin, logSize, logHash, rest) {
    this.origin = origin;
    this.logSize = logSize;
    this.logHash = logHash;
    this.rest = rest;
  }
  static fromString(note) {
    const lines = note.trimEnd().split("\n");
    if (lines.length < 3) {
      throw new Error("Too few lines in checkpoint header");
    }
    const origin = lines[0];
    const logSize = BigInt(lines[1]);
    const rootHash = base64ToUint8Array(lines[2]);
    const rest = lines.slice(3);
    return new _LogCheckpoint(origin, logSize, rootHash, rest);
  }
};
async function verifyCheckpoint(entry, log) {
  const proof = entry.inclusionProof;
  if (!proof?.checkpoint?.envelope) {
    throw new Error("Missing checkpoint in inclusion proof");
  }
  const signedNote = SignedNote.fromString(proof.checkpoint.envelope);
  const checkpoint = LogCheckpoint.fromString(signedNote.note);
  const data = stringToUint8Array(signedNote.note);
  let valid = false;
  for (const sig of signedNote.signatures) {
    if (uint8ArrayEqual(sig.keyHint, log.logId.subarray(0, 4)) && await verifySignature(log.publicKey, data, sig.signature, log.hashAlgorithm)) {
      valid = true;
    }
  }
  if (!valid) {
    throw new Error("Invalid checkpoint signature");
  }
  if (checkpoint.logSize !== BigInt(proof.treeSize) || !uint8ArrayEqual(checkpoint.logHash, base64ToUint8Array(proof.rootHash))) {
    throw new Error("Checkpoint does not match inclusion proof");
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/tlog/merkle.js
init_dist();
async function verifyMerkleInclusion(entry) {
  if (!entry.inclusionProof) {
    throw new Error("Missing inclusion proof");
  }
  const proof = entry.inclusionProof;
  const index = Number(proof.logIndex);
  const size = Number(proof.treeSize);
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) {
    throw new Error(`Invalid log index: ${proof.logIndex}`);
  }
  const leafHash = await hashLeaf(base64ToUint8Array(entry.canonicalizedBody));
  const ok = await verifyInclusionProof(leafHash, index, size, base64ToUint8Array(proof.rootHash), proof.hashes.map(base64ToUint8Array));
  if (!ok) {
    throw new Error("Calculated root hash does not match inclusion proof");
  }
}

// node_modules/@freedomofpress/sigstore-browser/dist/trust/tuf.js
init_dist();
var DEFAULT_CONFIG = {
  metadataUrl: "https://tuf-repo-cdn.sigstore.dev/",
  targetBaseUrl: "https://tuf-repo-cdn.sigstore.dev/targets/",
  namespace: "tuf-cache",
  trustedRootTarget: "trusted_root.json",
  cacheTTL: 36e5
  // 1 hour
};
var TrustedRootProvider = class {
  constructor(options = {}) {
    const metadataUrl = options.metadataUrl || DEFAULT_CONFIG.metadataUrl;
    this.metadataUrl = metadataUrl.endsWith("/") ? metadataUrl : `${metadataUrl}/`;
    const targetBaseUrl = options.targetBaseUrl || DEFAULT_CONFIG.targetBaseUrl;
    this.targetBaseUrl = targetBaseUrl.endsWith("/") ? targetBaseUrl : `${targetBaseUrl}/`;
    this.initialRoot = options.initialRoot;
    this.namespace = options.namespace || DEFAULT_CONFIG.namespace;
    this.trustedRootTarget = options.trustedRootTarget || DEFAULT_CONFIG.trustedRootTarget;
    this.cacheTTL = options.cacheTTL ?? DEFAULT_CONFIG.cacheTTL;
    this.disableCache = options.disableCache ?? false;
  }
  /**
   * Initialize the TUF client
   * Lazy initialization to avoid loading TUF client until needed
   */
  async initTUFClient() {
    if (this.tufClient) {
      return;
    }
    try {
      const { TUFClient: TUFClient2 } = await Promise.resolve().then(() => (init_tuf(), tuf_exports));
      const rootMetadata = this.initialRoot || await this.getDefaultRoot();
      this.tufClient = new TUFClient2(this.metadataUrl, rootMetadata, this.namespace, this.targetBaseUrl, { disableCache: this.disableCache });
    } catch (error) {
      throw new Error(`Failed to initialize TUF client: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  /**
   * Get the default embedded root metadata
   * Returns the TUF root.json that bootstraps the TUF client
   */
  async getDefaultRoot() {
    const { default: tufRootBase64 } = await Promise.resolve().then(() => (init_tuf_root(), tuf_root_exports));
    return base64Decode(tufRootBase64);
  }
  /**
   * Check if cached trusted root is still valid
   */
  isCacheValid() {
    if (!this.cachedRoot || !this.cacheTimestamp) {
      return false;
    }
    const now = Date.now();
    return now - this.cacheTimestamp < this.cacheTTL;
  }
  /**
   * Get the Sigstore trusted root metadata
   * Uses TUF to securely fetch and verify the trusted root
   *
   * @returns Promise<TrustedRoot> The verified trusted root metadata
   * @throws Error if TUF verification fails or root cannot be fetched
   */
  async getTrustedRoot() {
    if (this.isCacheValid() && this.cachedRoot) {
      return this.cachedRoot;
    }
    await this.initTUFClient();
    if (!this.tufClient) {
      throw new Error("TUF client not initialized");
    }
    try {
      await this.tufClient.updateTUF();
      const trustedRootBuffer = await this.tufClient.getTarget(this.trustedRootTarget);
      const trustedRootJson = Uint8ArrayToString(new Uint8Array(trustedRootBuffer));
      const trustedRoot = JSON.parse(trustedRootJson);
      this.cachedRoot = trustedRoot;
      this.cacheTimestamp = Date.now();
      return trustedRoot;
    } catch (error) {
      throw new Error(`Failed to fetch trusted root via TUF: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  /**
   * Manually refresh the trusted root from TUF
   * Bypasses cache and forces a fresh fetch
   *
   * @returns Promise<TrustedRoot> The updated trusted root metadata
   */
  async refreshTrustedRoot() {
    this.cachedRoot = void 0;
    this.cacheTimestamp = void 0;
    return await this.getTrustedRoot();
  }
  /**
   * Clear the cached trusted root
   * Next call to getTrustedRoot() will fetch fresh data
   */
  clearCache() {
    this.cachedRoot = void 0;
    this.cacheTimestamp = void 0;
  }
};

// node_modules/@freedomofpress/sigstore-browser/dist/sigstore.js
var MEDIA_TYPE_BASE = "application/vnd.dev.sigstore.bundle";
var MAX_SUBJECTS = 1024;
var MAX_SUBJECT_DIGESTS = 32;
function countOperators(operators) {
  if (operators.size === 0)
    return 0;
  return Math.max(1, operators.size - (operators.has("") ? 1 : 0));
}
var BUNDLE_VERSIONS = ["0.1", "0.2", "0.3"];
function getBundleVersion(mediaType, enabled) {
  for (const version of enabled) {
    if (mediaType === `${MEDIA_TYPE_BASE}+json;version=${version}` || mediaType === `${MEDIA_TYPE_BASE}.v${version}+json`) {
      return version;
    }
  }
  throw new Error(`Unsupported bundle media type: ${mediaType}`);
}
var SigstoreVerifier = class {
  constructor(options = {}) {
    this.root = void 0;
    this.rawRoot = void 0;
    this.verifyDigest = options.verifyDigest;
    this.bundleVersions = options.bundleVersions ?? ["0.2", "0.3"];
    if (!this.bundleVersions.length || this.bundleVersions.some((v) => !BUNDLE_VERSIONS.includes(v))) {
      throw new Error(`bundleVersions must be a non-empty subset of ${BUNDLE_VERSIONS.join(", ")}`);
    }
    this.options = {
      tlogThreshold: options.tlogThreshold ?? 1,
      ctlogThreshold: options.ctlogThreshold ?? 1,
      tsaThreshold: options.tsaThreshold ?? 0
    };
    for (const [name, threshold] of Object.entries(this.options)) {
      if (!Number.isSafeInteger(threshold) || threshold < 0) {
        throw new Error(`${name} must be a non-negative safe integer`);
      }
    }
  }
  // Loads every Rekor key; entries select theirs by log ID and SETs are checked against its validity window.
  async loadLog(logs) {
    return Promise.all(logs.map(async (log) => ({
      publicKey: await importKey(log.publicKey.keyDetails, log.publicKey.keyDetails, log.publicKey.rawBytes),
      logId: base64ToUint8Array(log.logId.keyId),
      hashAlgorithm: log.hashAlgorithm,
      // Empty means unknown; countOperators never adds it to the named operator count.
      operator: log.operator || "",
      validFor: parseValidityPeriod(log.publicKey.validFor)
    })));
  }
  // Loads every CT log; SCTs select their log by ID and are checked against its validity window.
  async loadCTLogs(ctlogs) {
    if (ctlogs.length === 0) {
      throw new Error("Could not find any CT logs in sigstore root.");
    }
    return Promise.all(ctlogs.map(async (log) => ({
      logID: base64ToUint8Array(log.logId.keyId),
      publicKey: await importKey(log.publicKey.keyDetails, log.publicKey.keyDetails, log.publicKey.rawBytes),
      operator: log.operator || "",
      validFor: parseValidityPeriod(log.publicKey.validFor)
    })));
  }
  // Adapted from https://github.com/sigstore/sigstore-js/blob/main/packages/verify/src/key/certificate.ts#L22-L53
  // Verifies that the leaf certificate chains to a trusted CA and is valid at the given timestamp.
  // Differences from sigstore-js:
  // - This is async (uses await) because our CertificateChainVerifier.verify() is async
  // - sigstore-js filters CAs using filterCertAuthorities() before calling this function,
  //   we do the timestamp filtering inline within this function
  async verifyCertificateChain(timestamp, leaf, certificateAuthorities) {
    let lastError;
    for (const ca of certificateAuthorities) {
      if (timestamp < ca.validFor.start || timestamp > ca.validFor.end) {
        continue;
      }
      try {
        const verifier = new CertificateChainVerifier({
          trustedCerts: ca.certChain,
          untrustedCert: leaf,
          timestamp
        });
        return await verifier.verify();
      } catch (err) {
        lastError = err;
      }
    }
    throw new Error(`Failed to verify certificate chain: ${lastError instanceof Error ? lastError.message : "No valid CAs found"}`);
  }
  // Loads every Fulcio CA; verifyCertificateChain() selects CAs by the observer timestamp.
  loadCA(cas) {
    return cas.filter((ca) => ca.certChain.certificates.length > 0).map((ca) => ({
      certChain: ca.certChain.certificates.map((cert) => X509Certificate.parse(base64ToUint8Array(cert.rawBytes))),
      validFor: parseValidityPeriod(ca.validFor)
    }));
  }
  async loadSigstoreRoot(rawRoot) {
    rawRoot.timestampAuthorities?.forEach((authority) => parseValidityPeriod(authority.validFor));
    const root = {
      rekor: await this.loadLog(rawRoot[SigstoreRoots.tlogs]),
      ctlogs: await this.loadCTLogs(rawRoot[SigstoreRoots.ctlogs]),
      certificateAuthorities: this.loadCA(rawRoot[SigstoreRoots.certificateAuthorities])
    };
    this.rawRoot = rawRoot;
    this.root = root;
  }
  /**
   * Load Sigstore trusted root via TUF
   * Uses The Update Framework for secure, verified updates of trusted root metadata
   *
   * @param tufProvider Optional TrustedRootProvider instance. If not provided, uses default Sigstore TUF repository
   */
  async loadSigstoreRootWithTUF(tufProvider) {
    const provider = tufProvider || new TrustedRootProvider();
    const trustedRoot = await provider.getTrustedRoot();
    await this.loadSigstoreRoot(trustedRoot);
  }
  // Adapted from https://github.com/sigstore/sigstore-js/blob/main/packages/verify/src/key/sct.ts
  // Key differences:
  // - Adds duplicate SCT detection (not in reference)
  // - Inline CT log filtering by logID and validity period (reference uses filterTLogAuthorities)
  // - Returns the distinct operators of the logs whose SCTs verified, for threshold checking
  async verifySCT(cert, issuer, ctlogs) {
    let extSCT;
    const clone = cert.clone();
    for (let i = 0; i < clone.extensions.length; i++) {
      const ext = clone.extensions[i];
      if (ext.subs[0].toOID() === EXTENSION_OID_SCT) {
        extSCT = new X509SCTExtension(ext);
        clone.extensions.splice(i, 1);
        break;
      }
    }
    if (!extSCT) {
      throw new Error("Certificate is missing required SCT extension");
    }
    if (extSCT.signedCertificateTimestamps.length === 0) {
      throw new Error("SCT extension is present but contains no SCTs");
    }
    const seenLogIds = /* @__PURE__ */ new Set();
    for (const sct of extSCT.signedCertificateTimestamps) {
      const logIdHex = Uint8ArrayToHex(sct.logID);
      if (seenLogIds.has(logIdHex)) {
        throw new Error(`Duplicate SCT found for log ID: ${logIdHex}`);
      }
      seenLogIds.add(logIdHex);
    }
    const preCert = new ByteStream();
    const issuerId = await sha256(issuer.publicKey);
    preCert.appendView(issuerId);
    const tbs = clone.tbsCertificate.toDER();
    preCert.appendUint24(tbs.length);
    preCert.appendView(tbs);
    const operators = /* @__PURE__ */ new Set();
    for (const sct of extSCT.signedCertificateTimestamps) {
      const validCTLogs = ctlogs.filter((log) => {
        if (!uint8ArrayEqual(log.logID, sct.logID))
          return false;
        return log.validFor.start <= sct.datetime && sct.datetime <= log.validFor.end;
      });
      const verified = await (async () => {
        for (const log of validCTLogs) {
          try {
            if (await sct.verify(preCert.buffer, log.publicKey)) {
              return log;
            }
          } catch {
          }
        }
        return void 0;
      })();
      if (!verified) {
        throw new Error("SCT verification failed");
      }
      operators.add(verified.operator);
    }
    return operators;
  }
  // Verifies the signed entry timestamp and returns the integrated time it binds.
  async verifySET(entry, promise, log) {
    const integratedTime = Number(entry.integratedTime);
    const integratedDate = new Date(integratedTime * 1e3);
    if (integratedDate < log.validFor.start || integratedDate > log.validFor.end) {
      throw new Error("Rekor key was not valid at the integrated time.");
    }
    const signed = stringToUint8Array(canonicalizeJCS({
      body: entry.canonicalizedBody,
      integratedTime,
      logIndex: Number(entry.logIndex),
      logID: Uint8ArrayToHex(log.logId)
    }));
    if (!await verifySignature(log.publicKey, signed, base64ToUint8Array(promise), log.hashAlgorithm)) {
      throw new Error("Failed to verify the inclusion promise in the provided bundle.");
    }
    return integratedDate;
  }
  // Fully verifies every entry from a trusted log and returns the SET-bound integrated times.
  // Entries from unknown logs are ignored; the threshold counts distinct log operators that verified.
  async verifyTlogEntries(cert, bundle, rekor) {
    const entries = bundle.verificationMaterial.tlogEntries;
    const requireProof = getBundleVersion(bundle.mediaType, this.bundleVersions) !== "0.1";
    const operators = /* @__PURE__ */ new Set();
    const integratedTimes = [];
    for (const entry of entries) {
      const logId = base64ToUint8Array(entry.logId.keyId);
      const log = rekor.find((l) => uint8ArrayEqual(l.logId, logId));
      if (!log)
        continue;
      const promise = entry.inclusionPromise?.signedEntryTimestamp;
      if (!entry.inclusionProof && (requireProof || !promise)) {
        throw new Error("Transparency log entry requires an inclusion proof.");
      }
      if (promise) {
        integratedTimes.push(await this.verifySET(entry, promise, log));
      }
      if (entry.inclusionProof) {
        await verifyMerkleInclusion(entry);
        await verifyCheckpoint(entry, log);
      }
      if (entry.integratedTime && !cert.validForDate(new Date(Number(entry.integratedTime) * 1e3))) {
        throw new Error("Artifact signing was logged outside of the certificate validity.");
      }
      await verifyTLogBody(entry, bundle, cert);
      operators.add(log.operator);
    }
    const verifiedOperators = countOperators(operators);
    if (verifiedOperators < this.options.tlogThreshold) {
      throw new Error(`Not enough verified transparency logs: ${verifiedOperators} < ${this.options.tlogThreshold}`);
    }
    return integratedTimes;
  }
  // Shared checks: policy, transparency log, timestamps, chain at every observer time, SCTs.
  // Returns the signing certificate and the bundle's signature.
  async verifyBundle(bundle, policy) {
    assertBundle(bundle);
    if (!this.root || !this.rawRoot) {
      throw new Error("Sigstore root is undefined");
    }
    const cert = bundle.verificationMaterial.certificate || bundle.verificationMaterial.x509CertificateChain?.certificates[0];
    if (!cert) {
      throw new Error("No certificate found in bundle");
    }
    const signingCert = X509Certificate.parse(base64ToUint8Array(cert.rawBytes));
    const signature = base64ToUint8Array(bundle.messageSignature ? bundle.messageSignature.signature : bundle.dsseEnvelope.signatures[0].sig);
    await policy.verify(signingCert);
    const integratedTimes = await this.verifyTlogEntries(signingCert, bundle, this.root.rekor);
    const timestamps = await verifyBundleTimestamp(bundle.verificationMaterial.timestampVerificationData, signature, this.rawRoot.timestampAuthorities || []);
    const tsaOperators = countOperators(new Set(timestamps.map((t) => t.operator)));
    if (tsaOperators < this.options.tsaThreshold) {
      throw new Error(`Not enough verified TSA operators: ${tsaOperators} < ${this.options.tsaThreshold}`);
    }
    const observerTimes = [...integratedTimes, ...timestamps.map((t) => t.signingTime)];
    if (observerTimes.length === 0) {
      throw new Error("No verified observer timestamp anchors the signature in time.");
    }
    let certPath = [];
    for (const ts of observerTimes) {
      certPath = await this.verifyCertificateChain(ts, signingCert, this.root.certificateAuthorities);
    }
    const issuerCert = certPath.length > 1 ? certPath[1] : certPath[0];
    const ctOperators = countOperators(await this.verifySCT(signingCert, issuerCert, this.root.ctlogs));
    if (ctOperators < this.options.ctlogThreshold) {
      throw new Error(`Not enough verified CT log operators: ${ctOperators} < ${this.options.ctlogThreshold}`);
    }
    return { signingCert, signature };
  }
  async verifyArtifactPolicy(policy, bundle, data, isDigestOnly = false) {
    if (isDigestOnly && data.byteLength !== 32) {
      throw new Error("SHA-256 digest must be exactly 32 bytes");
    }
    const { signingCert, signature } = await this.verifyBundle(bundle, policy);
    if (bundle.dsseEnvelope) {
      if (bundle.dsseEnvelope.payloadType !== "application/vnd.in-toto+json") {
        throw new Error(`Unsupported DSSE payload type: ${bundle.dsseEnvelope.payloadType}`);
      }
      const payloadBytes = base64ToUint8Array(bundle.dsseEnvelope.payload);
      const payload = JSON.parse(Uint8ArrayToString(payloadBytes));
      if (!Array.isArray(payload?.subject) || payload.subject.length === 0 || payload.subject.length > MAX_SUBJECTS) {
        throw new Error(`DSSE payload must have between 1 and ${MAX_SUBJECTS} subjects`);
      }
      let artifactDigest;
      if (isDigestOnly) {
        artifactDigest = Uint8ArrayToHex(data);
      } else {
        artifactDigest = Uint8ArrayToHex(await sha256(data));
      }
      let matchedSubject = false;
      for (const subject of payload.subject) {
        const digests = subject?.digest;
        if (!digests || typeof digests !== "object" || Array.isArray(digests) || Object.keys(digests).length > MAX_SUBJECT_DIGESTS) {
          throw new Error(`Invalid DSSE subject digest map (maximum ${MAX_SUBJECT_DIGESTS} digests)`);
        }
        matchedSubject || (matchedSubject = typeof digests.sha256 === "string" && artifactDigest === digests.sha256.toLowerCase());
      }
      if (!matchedSubject) {
        throw new Error(`Artifact digest ${artifactDigest} does not match any subject in DSSE payload`);
      }
      const pae = preAuthEncoding(bundle.dsseEnvelope.payloadType, payloadBytes);
      const publicKey = await signingCert.publicKeyObj;
      const verified = await verifySignature(publicKey, pae, signature);
      if (!verified) {
        throw new Error("DSSE signature verification failed");
      }
    } else {
      const { messageDigest } = bundle.messageSignature;
      const digest2 = isDigestOnly ? data : await sha256(data);
      if (messageDigest.algorithm !== "SHA2_256" || !uint8ArrayEqual(digest2, base64ToUint8Array(messageDigest.digest))) {
        throw new Error("Artifact digest does not match the bundle message digest");
      }
      const publicKey = await signingCert.publicKeyObj;
      if (isDigestOnly) {
        if (!this.verifyDigest) {
          throw new Error("Digest-only verification needs the verifyDigest option");
        }
        const verified = await this.verifyDigest(publicKey, data, signature);
        if (!verified) {
          throw new Error("Error verifying signature over digest");
        }
      } else {
        const verified = await verifySignature(publicKey, data, signature);
        if (!verified) {
          const keyAlg = publicKey.algorithm.name || "unknown";
          throw new Error(`Error verifying artifact signature. Key algorithm: ${keyAlg}, Data length: ${data.length}, Signature length: ${signature.length}`);
        }
      }
    }
    return true;
  }
  async verifyArtifact(identity, issuer, bundle, data, isDigestOnly = false) {
    const policy = new AllOf([
      new Identity({ identity }),
      new AnyOf([
        new OIDCIssuerV2(issuer),
        new OIDCIssuer(issuer)
      ])
    ]);
    return this.verifyArtifactPolicy(policy, bundle, data, isDigestOnly);
  }
  /**
   * Verify a DSSE bundle using a verification policy.
   * This matches sigstore-python's verify_dsse API.
   *
   * Reference: https://github.com/sigstore/sigstore-python/blob/main/sigstore/verify/verifier.py#L388
   *
   * Unlike verify_artifact which verifies an artifact against a bundle,
   * this method verifies the DSSE envelope itself and returns the payload.
   * The caller is responsible for checking that the payload matches their
   * expected artifact (e.g., by checking subjects in an in-toto statement).
   *
   * @param bundle - The Sigstore bundle containing the DSSE envelope
   * @param policy - A verification policy to apply to the signing certificate
   * @returns The payload type and payload bytes from the verified envelope
   */
  async verifyDsse(bundle, policy) {
    const { signingCert, signature } = await this.verifyBundle(bundle, policy);
    if (!bundle.dsseEnvelope) {
      throw new Error("Bundle does not contain a DSSE envelope");
    }
    const payloadBytes = base64ToUint8Array(bundle.dsseEnvelope.payload);
    const pae = preAuthEncoding(bundle.dsseEnvelope.payloadType, payloadBytes);
    const publicKey = await signingCert.publicKeyObj;
    const verified = await verifySignature(publicKey, pae, signature);
    if (!verified) {
      throw new Error("DSSE signature verification failed");
    }
    for (const entry of bundle.verificationMaterial.tlogEntries) {
      const { kind, version } = entry.kindVersion;
      if (kind !== "dsse" && !(kind === "hashedrekord" && version === "0.0.2")) {
        throw new Error(`Expected entry type dsse or hashedrekord 0.0.2, got ${kind} ${version}`);
      }
    }
    return {
      payloadType: bundle.dsseEnvelope.payloadType,
      payload: payloadBytes
    };
  }
};
export {
  AllOf,
  GITHUB_OIDC_ISSUER,
  Identity,
  OIDCIssuerV2,
  SigstoreVerifier,
  TrustedRootProvider
};
