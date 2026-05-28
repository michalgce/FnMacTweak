// Frida runtime trace for FnMacTweak IPA patch points.
//
// Usage:
//   frida -n FortniteClient-IOS-Shipping -l tools/trace_fortnite_patch_paths.js
//
// Keep this script diagnostic-only: it logs hits and does not modify return
// values or process memory.

'use strict';

const PATCH_POINTS = [
  {
    module: 'MarketplaceKitWrapper',
    offset: 0x65a4,
    label: 'MarketplaceKitWrapper 0x65A4 getCurrent fallback force',
  },
  {
    module: 'MarketplaceKitWrapper',
    offset: 0x7b24,
    label: 'MarketplaceKitWrapper 0x7B24 force secondary fallback branch',
  },
  {
    module: 'MarketplaceKitWrapper',
    offset: 0x999c,
    label: 'MarketplaceKitWrapper 0x999C force tertiary fallback branch',
  },
];

function now() {
  return new Date().toISOString();
}

function log(message) {
  console.log(`[${now()}] ${message}`);
}

function shortBacktrace(context) {
  return Thread.backtrace(context, Backtracer.ACCURATE)
    .slice(0, 10)
    .map(DebugSymbol.fromAddress)
    .map((symbol) => `    ${symbol}`)
    .join('\n');
}

function findModuleByLooseName(name) {
  const modules = Process.enumerateModules();
  return modules.find((module) => {
    return module.name === name ||
      module.name.includes(name) ||
      module.path.includes(`/${name}.framework/`) ||
      module.path.endsWith(`/${name}`);
  });
}

function attachPatchPoint(point) {
  const module = findModuleByLooseName(point.module);
  if (!module) {
    log(`MISS module=${point.module}`);
    return;
  }

  const address = module.base.add(point.offset);
  log(`ATTACH ${point.label} module=${module.name} base=${module.base} addr=${address}`);

  Interceptor.attach(address, {
    onEnter(args) {
      log(`HIT ${point.label} thread=${this.threadId}`);
      log(shortBacktrace(this.context));
    },
  });
}

function attachObjCMethod(className, selector, label) {
  if (!ObjC.available) return;
  const klass = ObjC.classes[className];
  if (!klass || !klass[selector]) {
    log(`MISS ObjC ${className} ${selector}`);
    return;
  }

  const impl = klass[selector].implementation;
  log(`ATTACH ObjC ${label} addr=${impl}`);

  Interceptor.attach(impl, {
    onEnter(args) {
      log(`HIT ObjC ${label} thread=${this.threadId}`);
      log(shortBacktrace(this.context));
    },
  });
}

function attachExport(name) {
  const address = Module.findExportByName(null, name);
  if (!address) {
    log(`MISS export ${name}`);
    return;
  }

  log(`ATTACH export ${name} addr=${address}`);
  Interceptor.attach(address, {
    onEnter(args) {
      log(`HIT export ${name} thread=${this.threadId}`);
      log(shortBacktrace(this.context));
    },
  });
}

function attachSysctlByName() {
  const address = Module.findExportByName(null, 'sysctlbyname');
  if (!address) {
    log('MISS export sysctlbyname');
    return;
  }

  log(`ATTACH export sysctlbyname addr=${address}`);
  Interceptor.attach(address, {
    onEnter(args) {
      const name = args[0].isNull() ? '(null)' : args[0].readUtf8String();
      if (!['hw.machine', 'hw.product', 'hw.model', 'hw.target'].includes(name)) return;
      this.shouldLog = true;
      log(`HIT export sysctlbyname ${name} thread=${this.threadId}`);
      log(shortBacktrace(this.context));
    },
  });
}

function main() {
  log(`START pid=${Process.id} arch=${Process.arch}`);
  for (const point of PATCH_POINTS) {
    attachPatchPoint(point);
  }

  attachExport('_availability_version_check');
  attachExport('sysctl');
  attachSysctlByName();
  attachObjCMethod('NSProcessInfo', '- isiOSAppOnMac', 'NSProcessInfo -isiOSAppOnMac');
  attachObjCMethod('NSProcessInfo', '- isProxy', 'NSProcessInfo -isProxy');
  attachObjCMethod('SKPaymentQueue', '+ defaultQueue', 'SKPaymentQueue +defaultQueue');
  attachObjCMethod('SKProductsRequest', '- start', 'SKProductsRequest -start');
  attachObjCMethod('SKReceiptRefreshRequest', '- start', 'SKReceiptRefreshRequest -start');
}

setImmediate(main);
