// Read-only network state inspection for Frida Gadget code_signing=required.
//
// This avoids Interceptor.attach() and code patching. It snapshots live ObjC
// networking objects and scans readable memory for known endpoint strings.

'use strict';

const MAX_OBJECTS_PER_CLASS = 80;
const MAX_BODY_PREVIEW_BYTES = 512;
const MAX_SCAN_HITS_PER_PATTERN = 80;
const MAX_SCAN_RANGE_BYTES = 128 * 1024 * 1024;

const URL_PATTERNS = [
  'epicgames.com',
  'ol.epicgames.com',
  'fngw.ol.epicgames.com',
  'datarouter.ol.epicgames.com',
  'appsflyersdk.com',
  'fortnite',
  'matchmaking',
  'Authorization',
  'X-Epic-Correlation-ID',
  'User-Agent',
];

function log(message) {
  console.log(`[${new Date().toISOString()}] ${message}`);
}

function redact(text) {
  if (!text) return '';
  return String(text)
    .replace(/Authorization\s*=\s*[^;}]+/gi, 'Authorization=<redacted>')
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/g, 'Bearer <redacted>')
    .replace(/accountId["'=:\s]+[A-Za-z0-9-]{16,}/gi, 'accountId=<redacted>')
    .replace(/UserID=([^&\s]+)/gi, 'UserID=<redacted>');
}

function safeString(value) {
  try {
    if (!value || value.isNull && value.isNull()) return '';
    return redact(value.toString());
  } catch (error) {
    return `<toString-error ${error}>`;
  }
}

function nsDataPreview(data) {
  try {
    if (!data || data.isNull && data.isNull()) return { length: 0, ascii: '', hex: '', base64: '' };
    const length = Number(data.length());
    if (!length) return { length, ascii: '', hex: '', base64: '' };
    const n = Math.min(length, MAX_BODY_PREVIEW_BYTES);
    const bytes = new Uint8Array(data.bytes().readByteArray(n));
    const ascii = Array.from(bytes)
      .map((byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.'))
      .join('');
    const hex = Array.from(bytes)
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join(' ');
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return { length, ascii: redact(ascii), hex, base64: btoa(binary) };
  } catch (error) {
    return { length: -1, ascii: `<NSData-error ${error}>`, hex: '', base64: '' };
  }
}

function callObj(obj, selector) {
  try {
    if (!obj || !obj[selector]) return null;
    return obj[selector]();
  } catch (_) {
    return null;
  }
}

function dumpRequest(prefix, req) {
  try {
    const url = callObj(req, 'URL');
    const method = callObj(req, 'HTTPMethod');
    const headers = callObj(req, 'allHTTPHeaderFields');
    const body = callObj(req, 'HTTPBody');
    const bodyPreview = body ? nsDataPreview(body) : { length: 0, ascii: '', hex: '', base64: '' };
    log(`${prefix} method=${safeString(method) || 'GET'} url=${safeString(url)} headers=${safeString(headers)} bodyLen=${bodyPreview.length} bodyAscii="${bodyPreview.ascii}" bodyBase64=${bodyPreview.base64}`);
  } catch (error) {
    log(`${prefix} request-dump-error=${error}`);
  }
}

function chooseClass(className, onObject) {
  if (!ObjC.available) return;
  const klass = ObjC.classes[className];
  if (!klass) {
    log(`OBJC class-miss ${className}`);
    return;
  }

  let count = 0;
  try {
    ObjC.choose(klass, {
      onMatch(object) {
        if (count >= MAX_OBJECTS_PER_CLASS) return 'stop';
        count++;
        try {
          onObject(new ObjC.Object(object), count);
        } catch (error) {
          log(`OBJC ${className} object-error index=${count} error=${error}`);
        }
      },
      onComplete() {
        log(`OBJC ${className} count=${count}`);
      },
    });
  } catch (error) {
    log(`OBJC choose failed class=${className} error=${error}`);
  }
}

function dumpNetworkObjects() {
  if (!ObjC.available) {
    log('ObjC unavailable');
    return;
  }

  for (const className of ['NSURLRequest', 'NSMutableURLRequest']) {
    chooseClass(className, (object, index) => dumpRequest(`OBJC ${className}#${index}`, object));
  }

  for (const className of ['NSURLSessionTask', 'NSURLSessionDataTask', 'NSURLSessionUploadTask', 'NSURLSessionDownloadTask', 'NSURLSessionWebSocketTask']) {
    chooseClass(className, (object, index) => {
      const state = safeString(callObj(object, 'state'));
      const current = callObj(object, 'currentRequest');
      const original = callObj(object, 'originalRequest');
      log(`OBJC ${className}#${index} state=${state} description=${safeString(object)}`);
      if (current) dumpRequest(`OBJC ${className}#${index}.currentRequest`, current);
      if (original) dumpRequest(`OBJC ${className}#${index}.originalRequest`, original);
    });
  }
}

function asciiToHexPattern(text) {
  return Array.from(text)
    .map((ch) => ch.charCodeAt(0).toString(16).padStart(2, '0'))
    .join(' ');
}

function readHitContext(address) {
  try {
    const start = address.sub(96);
    const bytes = new Uint8Array(start.readByteArray(256));
    return redact(Array.from(bytes)
      .map((byte) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.'))
      .join(''));
  } catch (error) {
    return `<context-error ${error}>`;
  }
}

function scanMemoryForStrings() {
  const ranges = Process.enumerateRanges({ protection: 'r--', coalesce: true })
    .filter((range) => range.size > 0 && range.size <= MAX_SCAN_RANGE_BYTES);
  log(`SCAN ranges=${ranges.length} patterns=${URL_PATTERNS.length}`);

  for (const patternText of URL_PATTERNS) {
    const pattern = asciiToHexPattern(patternText);
    let hits = 0;
    for (const range of ranges) {
      if (hits >= MAX_SCAN_HITS_PER_PATTERN) break;
      try {
        Memory.scan(range.base, range.size, pattern, {
          onMatch(address) {
            hits++;
            log(`SCAN hit pattern="${patternText}" address=${address} context="${readHitContext(address)}"`);
            if (hits >= MAX_SCAN_HITS_PER_PATTERN) return 'stop';
          },
          onError(reason) {
            log(`SCAN range-error pattern="${patternText}" base=${range.base} size=${range.size} reason=${reason}`);
          },
          onComplete() {},
        });
      } catch (error) {
        log(`SCAN failed pattern="${patternText}" base=${range.base} size=${range.size} error=${error}`);
      }
    }
    log(`SCAN pattern="${patternText}" hits=${hits}`);
  }
}

function dumpModules() {
  const names = ['FortniteClient-IOS-Shipping', 'EOSSDK', 'CFNetwork', 'Network', 'Foundation', 'FridaGadget', 'FnMacTweak'];
  const modules = Process.enumerateModules();
  for (const name of names) {
    const found = modules.find((module) => module.name.includes(name) || module.path.includes(name));
    log(found ? `MODULE ${name} base=${found.base} size=${found.size} path=${found.path}` : `MODULE ${name} MISS`);
  }
}

function main() {
  log(`START read-network-state pid=${Process.id} arch=${Process.arch}`);
  dumpModules();
  dumpNetworkObjects();
  setTimeout(scanMemoryForStrings, 1000);
}

setImmediate(main);
