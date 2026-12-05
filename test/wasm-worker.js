// Runs a WASI command module (the core's tests as WebAssembly) in a worker through firefox/wasi.js, with the files it
// reads put in first, and posts its output and exit code back.
"use strict";
importScripts("wasi.js");
onmessage = async e => {
  const { module, files } = e.data;
  const fs = Wasi();
  for (const [path, url] of Object.entries(files)) fs.put(path, new Uint8Array(await (await fetch(url)).arrayBuffer()));
  let code = 0;
  try {
    const { instance } = await WebAssembly.instantiateStreaming(fetch(module), fs.imports);
    fs.use(instance.exports.memory);
    instance.exports._start();
  } catch (err) {
    if (err instanceof WasiExit) code = err.code;
    else { fs.stdout += "\nthrown: " + err; code = 99; }
  }
  postMessage({ output: fs.stdout, code });
};
