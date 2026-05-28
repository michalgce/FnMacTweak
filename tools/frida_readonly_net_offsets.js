// Read-only Frida inspection for Fortnite networking offsets.
//
// Usage:
//   frida -n FortniteClient-IOS-Shipping -l tools/frida_readonly_net_offsets.js
//
// This script does not use Interceptor, breakpoints, writes, or return-value
// changes. It only reads module metadata, code bytes/instructions, and writable
// memory ranges looking for direct pointers to known offsets.

'use strict';

const MODULE_HINTS = [
  'FortniteClient-IOS-Shipping',
  'FortniteClient-IOS',
  'FortniteGame',
];

const OFFSETS = [
  ['PacketHandler::Incoming', 0x3367aa0],
  ['PacketHandler::Outgoing', 0x3367ee4],
  ['SendBunch.string-function', 0x34ee9a4],
  ['NetDriverRPC.stack-hit', 0x3661770],
  ['NetDriverRPC.alt-stack', 0x3656f6c],
  ['ProcessRemoteFunctionForChannelPrivate', 0x3679cf0],
  ['UNetDriver::ProcessRemoteFunction', 0x367d9b8],
  ['SocketSend.stack-hit', 0x42e8ce8],
  ['SocketRecv.stack-hit', 0x42fac80],
  ['UNetConnection::ReceivedPacket.xref1', 0x0d72140],
  ['UNetConnection::ReceivedPacket.xref2', 0x0d7216c],
  ['UNetConnection::ReceivedPacket.xref3', 0x0d724f0],
  ['UNetConnection::ReceivedPacket.xref4', 0x0d727a0],
  ['UNetConnection::ReceivedPacket.xref5', 0x0d72884],
  ['STAT_NetReceiveRPC_ProcessRemoteFunction', 0x0d7f014],
  ['AESGCM::Decrypt', 0x8c09eb0],
  ['AESGCM::Encrypt', 0x8c0a214],
];

const MAX_POINTER_MATCHES = 128;

function now() {
  return new Date().toISOString();
}

function log(message) {
  console.log(`[${now()}] ${message}`);
}

function findFortniteModule() {
  const modules = Process.enumerateModules();
  for (const hint of MODULE_HINTS) {
    const found = modules.find((module) => {
      return module.name.includes(hint) || module.path.includes(hint);
    });
    if (found) return found;
  }
  return modules.find((module) => module.path.includes('.app/'));
}

function safeHexdump(address, length) {
  try {
    return hexdump(address, { offset: 0, length, header: false, ansi: false });
  } catch (error) {
    return `hexdump-error=${error}`;
  }
}

function disassemble(address, count) {
  const lines = [];
  let cursor = address;
  for (let i = 0; i < count; i++) {
    try {
      const instruction = Instruction.parse(cursor);
      lines.push(`${cursor}: ${instruction}`);
      cursor = cursor.add(instruction.size);
    } catch (error) {
      lines.push(`${cursor}: disasm-error=${error}`);
      break;
    }
  }
  return lines.join('\n');
}

function ptrKey(pointerValue) {
  return pointerValue.toString().toLowerCase();
}

function ptrLowKey(pointerValue) {
  try {
    return pointerValue.and(ptr('0x0000000fffffffff')).toString().toLowerCase();
  } catch (_) {
    return ptrKey(pointerValue);
  }
}

function scanWritablePointers(module, targets) {
  const exact = new Map();
  const low = new Map();
  for (const target of targets) {
    exact.set(ptrKey(target.address), target);
    low.set(ptrLowKey(target.address), target);
  }

  let scannedRanges = 0;
  let scannedBytes = 0;
  let matches = 0;

  const ranges = Process.enumerateRanges({ protection: 'rw-', coalesce: true })
    .concat(Process.enumerateRanges({ protection: 'rwx', coalesce: true }))
    .filter((range) => {
      return !range.file || range.file.path === module.path || range.file.path.includes('/Fortnite');
    });

  for (const range of ranges) {
    if (matches >= MAX_POINTER_MATCHES) break;
    scannedRanges++;
    scannedBytes += range.size;

    const end = range.base.add(range.size);
    for (let p = range.base; p.compare(end.sub(Process.pointerSize)) <= 0; p = p.add(Process.pointerSize)) {
      let value;
      try {
        value = p.readPointer();
      } catch (_) {
        continue;
      }
      if (value.isNull()) continue;

      const target = exact.get(ptrKey(value)) || low.get(ptrLowKey(value));
      if (!target) continue;

      const off = p.sub(module.base);
      log(`PTR-XREF label=${target.label} pointerAt=${p} pointerOff=${off} value=${value} target=${target.address} range=${range.base}-${end} prot=${range.protection}`);
      matches++;
      if (matches >= MAX_POINTER_MATCHES) break;
    }
  }

  log(`PTR-XREF-SUMMARY ranges=${scannedRanges} bytes=${scannedBytes} matches=${matches} max=${MAX_POINTER_MATCHES}`);
}

function main() {
  log(`START pid=${Process.id} arch=${Process.arch} pointerSize=${Process.pointerSize}`);

  const module = findFortniteModule();
  if (!module) {
    log('MISS Fortnite module');
    return;
  }

  log(`MODULE name=${module.name} base=${module.base} size=${module.size} path=${module.path}`);

  const targets = OFFSETS.map(([label, offset]) => {
    return { label, offset, address: module.base.add(offset) };
  });

  for (const target of targets) {
    const range = Process.findRangeByAddress(target.address);
    const imageEnd = module.base.add(module.size);
    const inModule = target.address.compare(module.base) >= 0 && target.address.compare(imageEnd) < 0;
    log(`TARGET label=${target.label} off=0x${target.offset.toString(16)} addr=${target.address} inModule=${inModule} range=${range ? `${range.base}+${range.size} ${range.protection}` : 'none'}`);
    log(`BYTES label=${target.label}\n${safeHexdump(target.address, 64)}`);
    log(`DISASM label=${target.label}\n${disassemble(target.address, 12)}`);
  }

  scanWritablePointers(module, targets);
  log('DONE read-only inspection');
}

setImmediate(main);
