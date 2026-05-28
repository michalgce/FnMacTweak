// Trace UE networking stages and UDP socket payloads without changing return
// values or buffers.
//
// Usage:
//   frida -n FortniteClient-IOS-Shipping -l tools/frida_ue_udp_trace.js

'use strict';

const MODULE_HINTS = [
  'FortniteClient-IOS-Shipping',
  'FortniteClient-IOS',
  'FortniteGame',
];

const UE_OFFSETS = [
  { label: 'PacketHandler::Outgoing.start', offset: 0x3367ee4, kind: 'packet-handler-outgoing' },
  { label: 'PacketHandler::Outgoing.hook', offset: 0x3367ee8, kind: 'packet-handler-outgoing' },
  { label: 'PacketHandler::Incoming.start', offset: 0x3367aa0, kind: 'packet-handler-incoming' },
  { label: 'PacketHandler::Incoming.hook', offset: 0x3367aa4, kind: 'packet-handler-incoming' },
  { label: 'AESGCM::Encrypt', offset: 0x8c0a214, kind: 'generic' },
  { label: 'AESGCM::Decrypt', offset: 0x8c09eb0, kind: 'generic' },
  { label: 'SendBunch.string-function', offset: 0x34ee9a4, kind: 'generic' },
  { label: 'NetDriverRPC.normal-stack', offset: 0x3661770, kind: 'generic' },
  { label: 'NetDriverRPC.alt-stack', offset: 0x3656f6c, kind: 'generic' },
  { label: 'ProcessRemoteFunctionForChannelPrivate', offset: 0x3679cf0, kind: 'generic' },
  { label: 'UNetDriver::ProcessRemoteFunction', offset: 0x367d9b8, kind: 'generic' },
  { label: 'UNetLow.alt-0', offset: 0x0d70870, kind: 'generic' },
  { label: 'UNetLow.alt-1', offset: 0x0d70f30, kind: 'generic' },
  { label: 'UNetLow.alt-2', offset: 0x0d71a1c, kind: 'generic' },
  { label: 'UNetLow.normal-0', offset: 0x0d738d4, kind: 'generic' },
  { label: 'UNetLow.normal-1', offset: 0x0d7a864, kind: 'generic' },
  { label: 'UNetLow.normal-2', offset: 0x0d7ce84, kind: 'generic' },
  { label: 'SocketSend.stack-hit', offset: 0x42e8ce8, kind: 'generic' },
];

const MAX_UE_EVENTS = 20000;
const MAX_SOCKET_EVENTS = 40000;
const MAX_DUMP_BYTES = 512;
const TRACE_ALL_SOCKET_IO = true;
const TRACE_ALL_MAX_BYTES = 2048;
const GAME_PORT_MIN = 9000;
const GAME_PORT_MAX = 9100;

let ueEventCount = 0;
let socketEventCount = 0;
const fdPeers = new Map();
let getpeernameFn = null;
const hookedAddresses = new Set();

function now() {
  return new Date().toISOString();
}

function log(message) {
  console.log(`[${now()}] ${message}`);
}

function findFortniteModule() {
  const modules = Process.enumerateModules();
  for (const hint of MODULE_HINTS) {
    const found = modules.find((module) => module.name.includes(hint) || module.path.includes(hint));
    if (found) return found;
  }
  return modules.find((module) => module.path.includes('.app/'));
}

function fnv1a64(bytes) {
  let value = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  for (const byte of bytes) {
    value ^= BigInt(byte);
    value = (value * prime) & 0xffffffffffffffffn;
  }
  return `0x${value.toString(16).padStart(16, '0')}`;
}

function readBytes(address, length) {
  if (!address || address.isNull() || length <= 0) return null;
  try {
    const n = Math.min(length, MAX_DUMP_BYTES);
    return new Uint8Array(address.readByteArray(n));
  } catch (_) {
    return null;
  }
}

function bytesBase64(bytes) {
  if (!bytes || bytes.length === 0) return '';
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function asciiPreview(bytes, limit = 96) {
  if (!bytes) return '';
  const out = [];
  for (const byte of bytes.slice(0, limit)) {
    out.push(byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.');
  }
  return out.join('') + (bytes.length > limit ? '...' : '');
}

function hexPreview(bytes, limit = 96) {
  if (!bytes) return '';
  const parts = [];
  for (const byte of bytes.slice(0, limit)) parts.push(byte.toString(16).padStart(2, '0'));
  return parts.join(' ') + (bytes.length > limit ? ' ...' : '');
}

function readU32(address) {
  try {
    if (!address || address.isNull()) return null;
    return address.readU32();
  } catch (_) {
    return null;
  }
}

function readI32(address) {
  try {
    if (!address || address.isNull()) return null;
    return address.readS32();
  } catch (_) {
    return null;
  }
}

function readBE16(address) {
  try {
    const hi = address.readU8();
    const lo = address.add(1).readU8();
    return ((hi << 8) | lo) >>> 0;
  } catch (_) {
    return 0;
  }
}

function sockaddrPort(sockaddr) {
  if (!sockaddr || sockaddr.isNull()) return 0;
  try {
    const family = sockaddr.add(1).readU8();
    if (family === 2) return readBE16(sockaddr.add(2));
    if (family === 30) return readBE16(sockaddr.add(2));
  } catch (_) {
    return 0;
  }
  return 0;
}

function sockaddrLabel(sockaddr) {
  if (!sockaddr || sockaddr.isNull()) return 'none';
  try {
    const family = sockaddr.add(1).readU8();
    const port = sockaddrPort(sockaddr);
    if (family === 2) {
      const a = sockaddr.add(4).readU8();
      const b = sockaddr.add(5).readU8();
      const c = sockaddr.add(6).readU8();
      const d = sockaddr.add(7).readU8();
      return `${a}.${b}.${c}.${d}:${port}`;
    }
    return `family=${family}:${port}`;
  } catch (error) {
    return `sockaddr-error=${error}`;
  }
}

function isGamePort(port) {
  return port >= GAME_PORT_MIN && port <= GAME_PORT_MAX;
}

function shouldLogSocket(peer, byteCount) {
  if (socketEventCount >= MAX_SOCKET_EVENTS) return false;
  if (peer && isGamePort(peer.port)) return true;
  if (!TRACE_ALL_SOCKET_IO) return false;
  return byteCount > 0 && byteCount <= TRACE_ALL_MAX_BYTES;
}

function peerForFd(fd) {
  return fdPeers.get(fd) || { label: 'unknown', port: 0 };
}

function getpeernamePeer(fd) {
  if (!getpeernameFn) {
    const address = Module.findGlobalExportByName('getpeername');
    if (!address) return { label: 'unknown', port: 0 };
    getpeernameFn = new NativeFunction(address, 'int', ['int', 'pointer', 'pointer']);
  }

  const sockaddr = Memory.alloc(128);
  const lenPtr = Memory.alloc(4);
  lenPtr.writeU32(128);
  const rc = getpeernameFn(fd, sockaddr, lenPtr);
  if (rc !== 0) return { label: 'unknown', port: 0 };
  const port = sockaddrPort(sockaddr);
  if (port <= 0) return { label: 'unknown', port: 0 };
  return { label: sockaddrLabel(sockaddr), port };
}

function resolvePeerForFd(fd) {
  let peer = peerForFd(fd);
  if (peer.port > 0) return peer;
  peer = getpeernamePeer(fd);
  if (peer.port > 0) fdPeers.set(fd, peer);
  return peer;
}

function backtraceOffsets(module, context) {
  try {
    return Thread.backtrace(context, Backtracer.ACCURATE)
      .slice(0, 24)
      .map((address) => {
        const offset = address.sub(module.base);
        const inModule = address.compare(module.base) >= 0 && address.compare(module.base.add(module.size)) < 0;
        return inModule ? `0x${offset.toString(16)}` : address.toString();
      })
      .join(',');
  } catch (error) {
    return `backtrace-error=${error}`;
  }
}

function hookPacketHandler(module, spec, address) {
  Interceptor.attach(address, {
    onEnter(args) {
      if (ueEventCount >= MAX_UE_EVENTS) return;
      this.enabled = true;
      this.selfPtr = args[0];
      this.packet = args[1];
      this.countBitsPtr = args[2];
      this.beforeBits = readI32(this.countBitsPtr);
      const beforeBytes = this.beforeBits !== null && this.beforeBits > 0 ? Math.ceil(this.beforeBits / 8) : 0;
      const bytes = readBytes(this.packet, beforeBytes);
      ueEventCount++;
      log(`UE enter label=${spec.label} off=0x${spec.offset.toString(16)} self=${this.selfPtr} packet=${this.packet} bits=${this.beforeBits} bytes=${beforeBytes} hash=${bytes ? fnv1a64(bytes) : ''} ascii="${asciiPreview(bytes)}" hex=${hexPreview(bytes)} payload_base64=${bytesBase64(bytes)} stack=${backtraceOffsets(module, this.context)}`);
    },
    onLeave() {
      if (!this.enabled || ueEventCount >= MAX_UE_EVENTS) return;
      const afterBits = readI32(this.countBitsPtr);
      const afterBytes = afterBits !== null && afterBits > 0 ? Math.ceil(afterBits / 8) : 0;
      const bytes = readBytes(this.packet, afterBytes);
      ueEventCount++;
      log(`UE leave label=${spec.label} packet=${this.packet} bits=${afterBits} bytes=${afterBytes} hash=${bytes ? fnv1a64(bytes) : ''} ascii="${asciiPreview(bytes)}" hex=${hexPreview(bytes)} payload_base64=${bytesBase64(bytes)}`);
    },
  });
}

function hookGenericUE(module, spec, address) {
  Interceptor.attach(address, {
    onEnter(args) {
      if (ueEventCount >= MAX_UE_EVENTS) return;
      ueEventCount++;
      const argText = [];
      for (let i = 0; i < 8; i++) argText.push(`x${i}=${args[i]}`);
      log(`UE call label=${spec.label} off=0x${spec.offset.toString(16)} ${argText.join(' ')} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
}

function hookUEOffsets(module) {
  for (const spec of UE_OFFSETS) {
    const address = module.base.add(spec.offset);
    const range = Process.findRangeByAddress(address);
    if (!range || !range.protection.includes('x')) {
      log(`UE hook skip label=${spec.label} addr=${address} reason=not-exec`);
      continue;
    }
    try {
      if (spec.kind === 'packet-handler-outgoing' || spec.kind === 'packet-handler-incoming') {
        hookPacketHandler(module, spec, address);
      } else {
        hookGenericUE(module, spec, address);
      }
      log(`UE hook ok label=${spec.label} addr=${address}`);
    } catch (error) {
      log(`UE hook failed label=${spec.label} addr=${address} error=${error}`);
    }
  }
}

function logSocketPayload(module, op, context, fd, peer, requested, result, bytes) {
  socketEventCount++;
  log(`SOCKET op=${op} fd=${fd} peer=${peer.label} port=${peer.port} requested=${requested} result=${result} hash=${bytes ? fnv1a64(bytes) : ''} ascii="${asciiPreview(bytes)}" hex=${hexPreview(bytes)} payload_base64=${bytesBase64(bytes)} stack=${backtraceOffsets(module, context)}`);
}

function hookConnect(module) {
  const address = Module.findGlobalExportByName('connect');
  if (!address) {
    log('socket hook miss connect');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.peer = { label: sockaddrLabel(args[1]), port: sockaddrPort(args[1]) };
    },
    onLeave(retval) {
      const result = retval.toInt32();
      if (result === 0 && this.peer.port > 0) fdPeers.set(this.fd, this.peer);
      if (isGamePort(this.peer.port) && socketEventCount < MAX_SOCKET_EVENTS) {
        socketEventCount++;
        log(`SOCKET op=connect fd=${this.fd} peer=${this.peer.label} port=${this.peer.port} result=${result} stack=${backtraceOffsets(module, this.context)}`);
      }
    },
  });
  log(`socket hook ok connect=${address}`);
}

function hookSocketCreate(module) {
  const address = Module.findGlobalExportByName('socket');
  if (!address) {
    log('socket hook miss socket');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.domain = args[0].toInt32();
      this.type = args[1].toInt32();
      this.protocol = args[2].toInt32();
    },
    onLeave(retval) {
      if (socketEventCount >= MAX_SOCKET_EVENTS) return;
      const fd = retval.toInt32();
      if (fd < 0) return;
      socketEventCount++;
      log(`SOCKET op=socket fd=${fd} domain=${this.domain} type=${this.type} protocol=${this.protocol} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
  log(`socket hook ok socket=${address}`);
}

function hookClose(module) {
  const address = Module.findGlobalExportByName('close');
  if (!address) {
    log('socket hook miss close');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.peer = resolvePeerForFd(this.fd);
      this.shouldLog = isGamePort(this.peer.port) && socketEventCount < MAX_SOCKET_EVENTS;
    },
    onLeave(retval) {
      if (this.shouldLog) {
        socketEventCount++;
        log(`SOCKET op=close fd=${this.fd} peer=${this.peer.label} port=${this.peer.port} result=${retval.toInt32()} stack=${backtraceOffsets(module, this.context)}`);
      }
      fdPeers.delete(this.fd);
    },
  });
  log(`socket hook ok close=${address}`);
}

function hookSend(module) {
  const address = Module.findGlobalExportByName('send');
  if (!address) {
    log('socket hook miss send');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.buf = args[1];
      this.len = args[2].toUInt32();
      this.peer = resolvePeerForFd(this.fd);
      this.shouldLog = shouldLogSocket(this.peer, this.len);
      if (this.shouldLog) this.bytes = readBytes(this.buf, this.len);
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      logSocketPayload(module, 'send', this.context, this.fd, this.peer, this.len, retval.toInt32(), this.bytes);
    },
  });
  log(`socket hook ok send=${address}`);
}

function hookSendto(module) {
  const address = Module.findGlobalExportByName('sendto');
  if (!address) {
    log('socket hook miss sendto');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.buf = args[1];
      this.len = args[2].toUInt32();
      this.dest = args[4];
      const port = sockaddrPort(this.dest);
      const mapped = resolvePeerForFd(this.fd);
      this.peer = port > 0 ? { label: sockaddrLabel(this.dest), port } : mapped;
      if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
      this.shouldLog = shouldLogSocket(this.peer, this.len);
      if (this.shouldLog) {
        this.bytes = readBytes(this.buf, this.len);
      }
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      logSocketPayload(module, 'sendto', this.context, this.fd, this.peer, this.len, retval.toInt32(), this.bytes);
    },
  });
  log(`socket hook ok sendto=${address}`);
}

function hookRecvfrom(module) {
  const address = Module.findGlobalExportByName('recvfrom');
  if (!address) {
    log('socket hook miss recvfrom');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.buf = args[1];
      this.len = args[2].toUInt32();
      this.src = args[4];
      this.peer = resolvePeerForFd(this.fd);
    },
    onLeave(retval) {
      const result = retval.toInt32();
      if (result <= 0 || socketEventCount >= MAX_SOCKET_EVENTS) return;
      const port = sockaddrPort(this.src);
      if (port > 0) this.peer = { label: sockaddrLabel(this.src), port };
      if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
      if (!shouldLogSocket(this.peer, result)) return;
      const bytes = readBytes(this.buf, result);
      logSocketPayload(module, 'recvfrom', this.context, this.fd, this.peer, this.len, result, bytes);
    },
  });
  log(`socket hook ok recvfrom=${address}`);
}

function hookRecv(module) {
  const address = Module.findGlobalExportByName('recv');
  if (!address) {
    log('socket hook miss recv');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.buf = args[1];
      this.len = args[2].toUInt32();
      this.peer = resolvePeerForFd(this.fd);
      this.shouldLog = shouldLogSocket(this.peer, this.len);
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      const result = retval.toInt32();
      if (result <= 0) return;
      const bytes = readBytes(this.buf, result);
      logSocketPayload(module, 'recv', this.context, this.fd, this.peer, this.len, result, bytes);
    },
  });
  log(`socket hook ok recv=${address}`);
}

function readIovPayload(iov, iovlen, result) {
  if (!iov || iov.isNull() || iovlen <= 0 || result <= 0) return null;
  const out = [];
  let remaining = Math.min(result, MAX_DUMP_BYTES);
  for (let i = 0; i < iovlen && remaining > 0; i++) {
    const entry = iov.add(i * (Process.pointerSize * 2));
    let base;
    let len;
    try {
      base = entry.readPointer();
      len = entry.add(Process.pointerSize).readU64().toNumber();
    } catch (_) {
      break;
    }
    if (!base || base.isNull() || len <= 0) continue;
    const bytes = readBytes(base, Math.min(len, remaining));
    if (!bytes) continue;
    for (const byte of bytes) out.push(byte);
    remaining -= bytes.length;
  }
  return new Uint8Array(out);
}

function hookSendmsg(module) {
  const address = Module.findGlobalExportByName('sendmsg');
  if (!address) {
    log('socket hook miss sendmsg');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.msg = args[1];
      this.peer = resolvePeerForFd(this.fd);
      try {
        const msgName = this.msg.readPointer();
        const msgNameLen = this.msg.add(Process.pointerSize).readU32();
        if (msgNameLen > 0 && !msgName.isNull()) {
          const port = sockaddrPort(msgName);
          if (port > 0) this.peer = { label: sockaddrLabel(msgName), port };
        }
        this.iov = this.msg.add(16).readPointer();
        this.iovlen = this.msg.add(24).readU32();
      } catch (_) {
        this.iov = ptr(0);
        this.iovlen = 0;
      }
      if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
      this.shouldLog = shouldLogSocket(this.peer, TRACE_ALL_MAX_BYTES);
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      const result = retval.toInt32();
      const bytes = readIovPayload(this.iov, this.iovlen, result);
      logSocketPayload(module, 'sendmsg', this.context, this.fd, this.peer, result, result, bytes);
    },
  });
  log(`socket hook ok sendmsg=${address}`);
}

function hookRecvmsg(module) {
  const address = Module.findGlobalExportByName('recvmsg');
  if (!address) {
    log('socket hook miss recvmsg');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.msg = args[1];
      this.peer = resolvePeerForFd(this.fd);
    },
    onLeave(retval) {
      const result = retval.toInt32();
      if (result <= 0 || socketEventCount >= MAX_SOCKET_EVENTS) return;
      try {
        const msgName = this.msg.readPointer();
        const msgNameLen = this.msg.add(Process.pointerSize).readU32();
        if (msgNameLen > 0 && !msgName.isNull()) {
          const port = sockaddrPort(msgName);
          if (port > 0) this.peer = { label: sockaddrLabel(msgName), port };
        }
      } catch (_) {
      }
      if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
      if (!shouldLogSocket(this.peer, result)) return;
      socketEventCount++;
      log(`SOCKET op=recvmsg fd=${this.fd} peer=${this.peer.label} port=${this.peer.port} requested=${result} result=${result} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
  log(`socket hook ok recvmsg=${address}`);
}

function hookSendmsgX(module) {
  const address = Module.findGlobalExportByName('sendmsg_x');
  if (!address) {
    log('socket hook miss sendmsg_x');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.msgArray = args[1];
      this.cnt = args[2].toInt32();
      this.peer = resolvePeerForFd(this.fd);
      this.shouldLog = shouldLogSocket(this.peer, TRACE_ALL_MAX_BYTES);
    },
    onLeave(retval) {
      if (!this.shouldLog) return;
      socketEventCount++;
      log(`SOCKET op=sendmsg_x fd=${this.fd} peer=${this.peer.label} port=${this.peer.port} count=${this.cnt} result=${retval.toInt32()} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
  log(`socket hook ok sendmsg_x=${address}`);
}

function hookRecvmsgX(module) {
  const address = Module.findGlobalExportByName('recvmsg_x');
  if (!address) {
    log('socket hook miss recvmsg_x');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
      this.msgArray = args[1];
      this.cnt = args[2].toInt32();
      this.peer = resolvePeerForFd(this.fd);
    },
    onLeave(retval) {
      const result = retval.toInt32();
      if (result <= 0 || !shouldLogSocket(this.peer, TRACE_ALL_MAX_BYTES)) return;
      socketEventCount++;
      log(`SOCKET op=recvmsg_x fd=${this.fd} peer=${this.peer.label} port=${this.peer.port} count=${this.cnt} result=${result} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
  log(`socket hook ok recvmsg_x=${address}`);
}

function hookConnectX(module) {
  const address = Module.findGlobalExportByName('connectx');
  if (!address) {
    log('socket hook miss connectx');
    return;
  }
  Interceptor.attach(address, {
    onEnter(args) {
      this.fd = args[0].toInt32();
    },
    onLeave(retval) {
      if (socketEventCount >= MAX_SOCKET_EVENTS) return;
      socketEventCount++;
      log(`SOCKET op=connectx fd=${this.fd} result=${retval.toInt32()} stack=${backtraceOffsets(module, this.context)}`);
    },
  });
  log(`socket hook ok connectx=${address}`);
}

function hookSocketVariant(module, name, attachKind) {
  const address = Module.findGlobalExportByName(name);
  if (!address) return false;
  const key = address.toString();
  if (hookedAddresses.has(key)) return false;
  hookedAddresses.add(key);

  if (attachKind === 'send') {
    Interceptor.attach(address, {
      onEnter(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.len = args[2].toUInt32();
        this.peer = resolvePeerForFd(this.fd);
        this.shouldLog = shouldLogSocket(this.peer, this.len);
        if (this.shouldLog) this.bytes = readBytes(this.buf, this.len);
      },
      onLeave(retval) {
        if (!this.shouldLog) return;
        logSocketPayload(module, name, this.context, this.fd, this.peer, this.len, retval.toInt32(), this.bytes);
      },
    });
    return true;
  }

  if (attachKind === 'sendto') {
    Interceptor.attach(address, {
      onEnter(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.len = args[2].toUInt32();
        const port = sockaddrPort(args[4]);
        const mapped = resolvePeerForFd(this.fd);
        this.peer = port > 0 ? { label: sockaddrLabel(args[4]), port } : mapped;
        if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
        this.shouldLog = shouldLogSocket(this.peer, this.len);
        if (this.shouldLog) this.bytes = readBytes(this.buf, this.len);
      },
      onLeave(retval) {
        if (!this.shouldLog) return;
        logSocketPayload(module, name, this.context, this.fd, this.peer, this.len, retval.toInt32(), this.bytes);
      },
    });
    return true;
  }

  if (attachKind === 'recv') {
    Interceptor.attach(address, {
      onEnter(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.len = args[2].toUInt32();
        this.peer = resolvePeerForFd(this.fd);
        this.shouldLog = shouldLogSocket(this.peer, this.len);
      },
      onLeave(retval) {
        if (!this.shouldLog) return;
        const result = retval.toInt32();
        if (result <= 0) return;
        logSocketPayload(module, name, this.context, this.fd, this.peer, this.len, result, readBytes(this.buf, result));
      },
    });
    return true;
  }

  if (attachKind === 'recvfrom') {
    Interceptor.attach(address, {
      onEnter(args) {
        this.fd = args[0].toInt32();
        this.buf = args[1];
        this.len = args[2].toUInt32();
        this.src = args[4];
        this.peer = resolvePeerForFd(this.fd);
      },
      onLeave(retval) {
        const result = retval.toInt32();
        if (result <= 0 || socketEventCount >= MAX_SOCKET_EVENTS) return;
        const port = sockaddrPort(this.src);
        if (port > 0) this.peer = { label: sockaddrLabel(this.src), port };
        if (this.peer.port > 0) fdPeers.set(this.fd, this.peer);
        if (!shouldLogSocket(this.peer, result)) return;
        logSocketPayload(module, name, this.context, this.fd, this.peer, this.len, result, readBytes(this.buf, result));
      },
    });
    return true;
  }

  return false;
}

function hookSocketExportVariants(module) {
  const variants = [
    ['__send', 'send'],
    ['send$NOCANCEL', 'send'],
    ['__sendto', 'sendto'],
    ['sendto$NOCANCEL', 'sendto'],
    ['__recv', 'recv'],
    ['recv$NOCANCEL', 'recv'],
    ['__recvfrom', 'recvfrom'],
    ['recvfrom$NOCANCEL', 'recvfrom'],
  ];

  let count = 0;
  for (const [name, kind] of variants) {
    try {
      if (hookSocketVariant(module, name, kind)) {
        count++;
        log(`socket variant hook ok name=${name}`);
      }
    } catch (error) {
      log(`socket variant hook failed name=${name} error=${error}`);
    }
  }
  log(`socket variant hook summary count=${count}`);
}

function hookNetworkFramework(module) {
  const names = [
    'nw_connection_send',
    'nw_connection_receive',
    'nw_connection_receive_message',
    'nw_connection_start',
    'nw_connection_cancel',
    'nw_connection_create',
  ];

  let count = 0;
  for (const name of names) {
    const address = Module.findGlobalExportByName(name);
    if (!address) continue;
    try {
      Interceptor.attach(address, {
        onEnter(args) {
          if (socketEventCount >= MAX_SOCKET_EVENTS) return;
          socketEventCount++;
          log(`NETWORK op=${name} x0=${args[0]} x1=${args[1]} x2=${args[2]} x3=${args[3]} stack=${backtraceOffsets(module, this.context)}`);
        },
      });
      count++;
      log(`network hook ok ${name}=${address}`);
    } catch (error) {
      log(`network hook failed ${name}=${address} error=${error}`);
    }
  }
  log(`network hook summary count=${count}`);
}

function hookSelfTest() {
  const address = Module.findGlobalExportByName('getpid');
  if (!address) {
    log('SELFTEST miss getpid');
    return;
  }
  let fired = false;
  try {
    Interceptor.attach(address, {
      onEnter() {
        fired = true;
        log('SELFTEST callback getpid fired');
      },
    });
    const getpid = new NativeFunction(address, 'int', []);
    const pid = getpid();
    log(`SELFTEST getpid result=${pid} callback=${fired ? 'YES' : 'NO'}`);
  } catch (error) {
    log(`SELFTEST failed error=${error}`);
  }
}

function main() {
  log(`START pid=${Process.id} arch=${Process.arch}`);
  const module = findFortniteModule();
  if (!module) {
    log('MISS Fortnite module');
    return;
  }
  log(`MODULE name=${module.name} base=${module.base} size=${module.size} path=${module.path}`);
  hookSelfTest();
  hookUEOffsets(module);
  hookSocketCreate(module);
  hookConnect(module);
  hookConnectX(module);
  hookClose(module);
  hookSend(module);
  hookSendto(module);
  hookSendmsg(module);
  hookSendmsgX(module);
  hookRecv(module);
  hookRecvmsg(module);
  hookRecvmsgX(module);
  hookRecvfrom(module);
  hookSocketExportVariants(module);
  hookNetworkFramework(module);
  log('READY tracing UE stages + socket UDP');
}

setImmediate(main);
