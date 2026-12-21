// evidencestore: a file input the site never puts in the page (input.click()
// on a detached element) sends no "change" event that content.js can hear.
// This part runs in the page's own world and passes such files on; the
// page's work goes on unchanged.
(() => {
  "use strict";
  const seen = new WeakSet();
  const watch = (input) => {
    if (!(input instanceof HTMLInputElement) || input.type !== "file" || input.isConnected || seen.has(input)) return;
    seen.add(input);
    input.addEventListener("change", () => {
      if (input.files && input.files.length) document.dispatchEvent(new CustomEvent("evidencestore-files", { detail: input.files }));
    });
  };
  const proto = HTMLInputElement.prototype;
  for (const name of ["click", "showPicker"]) {
    const own = proto[name];
    if (typeof own !== "function") continue;
    proto[name] = function (...args) {
      try { watch(this); } catch (e) { /* never in the page's way */ }
      return own.apply(this, args);
    };
  }
})();
