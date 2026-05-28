function logBacktrace(label, context) {
  console.log("\n[exit-trace] " + label);
  try {
    const frames = Thread.backtrace(context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress)
      .join("\n");
    console.log(frames);
  } catch (e) {
    console.log("[exit-trace] backtrace failed: " + e);
  }
}

function hookExport(name) {
  const ptr = Module.findGlobalExportByName(name);
  if (!ptr) {
    console.log("[exit-trace] missing export " + name);
    return;
  }
  console.log("[exit-trace] hook " + name + " at " + ptr);
  Interceptor.attach(ptr, {
    onEnter(args) {
      const status = name === "abort" ? "" : " status=" + args[0].toInt32();
      logBacktrace(name + status, this.context);
    },
  });
}

["exit", "_exit", "abort"].forEach(hookExport);

ObjC.schedule(ObjC.mainQueue, function () {
  if (!ObjC.available) return;
  const app = ObjC.classes.UIApplication;
  if (!app) return;
  [
    "- terminateWithSuccess",
    "- terminateWithSuccess:",
    "- _terminateWithStatus:",
    "- _performTerminationWithStatus:",
  ].forEach(function (sel) {
    if (!app[sel]) return;
    Interceptor.attach(app[sel].implementation, {
      onEnter(args) {
        logBacktrace("UIApplication " + sel, this.context);
      },
    });
    console.log("[exit-trace] hook UIApplication " + sel);
  });
});

console.log("[exit-trace] ready");
