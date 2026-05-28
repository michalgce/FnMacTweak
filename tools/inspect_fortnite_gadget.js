// Read-only Frida Gadget inspection script for code_signing=required mode.
//
// This avoids Interceptor.attach(), which is blocked by Frida Gadget's
// code-signing policy on jailed iOS/iOS-on-Mac.

'use strict';

const PATCH_POINTS = [
  {
    module: 'MarketplaceKitWrapper',
    vmaddr: 0x65a4,
    label: 'MarketplaceKitWrapper 0x65A4 getCurrent fallback force',
  },
  {
    module: 'MarketplaceKitWrapper',
    vmaddr: 0x7b24,
    label: 'MarketplaceKitWrapper 0x7B24 force secondary fallback branch',
  },
  {
    module: 'MarketplaceKitWrapper',
    vmaddr: 0x999c,
    label: 'MarketplaceKitWrapper 0x999C force tertiary fallback branch',
  },
];

const TEXT_VMADDR = 0x4000;

function log(message) {
  console.log(`[${new Date().toISOString()}] ${message}`);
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

function dumpModule(name) {
  const module = findModuleByLooseName(name);
  if (!module) {
    log(`MISS module=${name}`);
    return null;
  }
  log(`MODULE ${module.name} base=${module.base} size=${module.size} path=${module.path}`);
  return module;
}

function dumpPatchPoint(point) {
  const module = findModuleByLooseName(point.module);
  if (!module) {
    log(`MISS ${point.label}`);
    return;
  }

  const runtimeOffset = point.vmaddr - TEXT_VMADDR;
  const address = module.base.add(runtimeOffset);
  let bytes = '(read failed)';
  try {
    bytes = address.readByteArray(4);
    bytes = Array.from(new Uint8Array(bytes))
      .map((value) => value.toString(16).padStart(2, '0'))
      .join('');
  } catch (error) {
    bytes = `read failed: ${error}`;
  }
  log(`PATCHPOINT ${point.label} vmaddr=0x${point.vmaddr.toString(16)} runtime=${address} bytes=${bytes}`);
}

function dumpExport(name) {
  const address = Module.findGlobalExportByName
    ? Module.findGlobalExportByName(name)
    : Module.findExportByName(null, name);
  log(`EXPORT ${name} ${address || 'MISS'}`);
}

function dumpObjCMethod(className, selector) {
  if (!ObjC.available) {
    log('ObjC unavailable');
    return;
  }
  const klass = ObjC.classes[className];
  if (!klass || !klass[selector]) {
    log(`OBJC MISS ${className} ${selector}`);
    return;
  }
  log(`OBJC ${className} ${selector} impl=${klass[selector].implementation}`);
}

function dumpFoundationPaths() {
  if (!ObjC.available) return;

  try {
    const env = ObjC.classes.NSProcessInfo.processInfo().environment();
    const home = env.objectForKey_('HOME');
    const tmpdir = env.objectForKey_('TMPDIR');
    log(`ENV HOME=${home ? home.toString() : '(nil)'}`);
    log(`ENV TMPDIR=${tmpdir ? tmpdir.toString() : '(nil)'}`);
  } catch (error) {
    log(`Foundation path dump failed: ${error}`);
  }
}

function main() {
  log(`START read-only pid=${Process.id} arch=${Process.arch}`);
  dumpFoundationPaths();
  dumpModule('FortniteClient-IOS-Shipping');
  dumpModule('FnMacTweak');
  dumpModule('FridaGadget');
  dumpModule('MarketplaceKitWrapper');
  dumpModule('StoreKit');

  for (const point of PATCH_POINTS) {
    dumpPatchPoint(point);
  }

  dumpExport('_availability_version_check');
  dumpExport('sysctl');
  dumpExport('sysctlbyname');
  dumpObjCMethod('NSProcessInfo', '- isiOSAppOnMac');
  dumpObjCMethod('NSProcessInfo', '- isProxy');
  dumpObjCMethod('SKPaymentQueue', '+ defaultQueue');
  dumpObjCMethod('SKProductsRequest', '- start');
  dumpObjCMethod('SKReceiptRefreshRequest', '- start');
}

setImmediate(main);
