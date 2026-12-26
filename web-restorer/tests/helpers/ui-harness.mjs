/**
 * Lightweight browser-DOM harness that mounts the real `src/ui/app.js` module so permanent
 * regressions can assert the actual zh-CN / en rendered panel text (rather than only looking up
 * i18n dictionary keys).
 */

let importSequence = 0;

const VOID_TAGS = new Set([
  "area",
  "base",
  "br",
  "col",
  "circle",
  "embed",
  "hr",
  "img",
  "input",
  "line",
  "link",
  "meta",
  "param",
  "path",
  "polygon",
  "rect",
  "source",
  "track",
  "wbr",
]);

const DEFAULT_BUBBLING_EVENTS = new Set([
  "click",
  "contextmenu",
  "dblclick",
  "dragenter",
  "dragleave",
  "dragover",
  "drop",
  "focusin",
  "focusout",
  "input",
  "keydown",
  "keypress",
  "keyup",
  "mousedown",
  "mousemove",
  "mouseup",
  "submit",
]);

function dispatchDomEvent(node, event) {
  const ev = event || {};
  if (!ev.type) ev.type = "event";
  if (!ev.target) ev.target = node;
  if (typeof ev.preventDefault !== "function") {
    ev.preventDefault = function preventDefault() {
      this.defaultPrevented = true;
    };
  }
  if (typeof ev.stopPropagation !== "function") {
    ev.stopPropagation = function stopPropagation() {
      this._stopped = true;
    };
  }
  if (typeof ev.stopImmediatePropagation !== "function") {
    ev.stopImmediatePropagation = function stopImmediatePropagation() {
      this._stopped = true;
      this._immediateStopped = true;
    };
  }
  const shouldBubble =
    ev.bubbles !== undefined
      ? Boolean(ev.bubbles)
      : DEFAULT_BUBBLING_EVENTS.has(String(ev.type));
  const doc = node && node._doc;
  if (ev.type === "click" && doc && typeof doc._recordFileInputClick === "function") {
    doc._recordFileInputClick(node, ev);
  }
  let current = node;
  while (current) {
    ev.currentTarget = current;
    ev._immediateStopped = false;
    const set = current.listeners && current.listeners.get(ev.type);
    if (set) {
      for (const listener of Array.from(set)) {
        listener.call(current, ev);
        if (ev._immediateStopped) break;
      }
    }
    if (!ev._immediateStopped) {
      const propertyHandler = current[`on${ev.type}`];
      if (typeof propertyHandler === "function") {
        propertyHandler.call(current, ev);
      }
    }
    if (!shouldBubble || ev._stopped) break;
    current = current.parentNode || null;
  }
  ev.currentTarget = null;
  return !ev.defaultPrevented;
}

class FakeClassList {
  constructor() {
    this._set = new Set();
  }

  _sync(value) {
    this._set = new Set(
      String(value || "")
        .split(/\s+/)
        .filter(Boolean),
    );
  }

  add(...names) {
    for (const name of names) {
      if (name) this._set.add(name);
    }
  }

  remove(...names) {
    for (const name of names) {
      this._set.delete(name);
    }
  }

  toggle(name, force) {
    if (force === true) {
      this._set.add(name);
      return true;
    }
    if (force === false) {
      this._set.delete(name);
      return false;
    }
    if (this._set.has(name)) {
      this._set.delete(name);
      return false;
    }
    this._set.add(name);
    return true;
  }

  contains(name) {
    return this._set.has(name);
  }

  toString() {
    return Array.from(this._set).join(" ");
  }
}

class FakeElement {
  constructor(tagName, attrs = {}, doc = null) {
    this.tagName = String(tagName).toUpperCase();
    this.attrs = new Map(Object.entries(attrs));
    this.id = attrs.id || "";
    this.type = attrs.type || "";
    this.nodeType = 1;
    this.nodeName = this.tagName;
    this._doc = doc;
    this.parentNode = null;
    this.children = [];
    this.listeners = new Map();
    this.style = {};
    this.value = attrs.value || "";
    this.checked = attrs.checked !== undefined;
    this.files = [];
    this.textContent = "";
    this.classList = new FakeClassList();
    this.classList._sync(attrs.class || "");
    this.hidden = attrs.hidden !== undefined;
    this.disabled = attrs.disabled !== undefined;
    this.ariaLabel = attrs["aria-label"] || "";
    this._innerHTML = "";
  }

  get className() {
    return this.classList.toString();
  }

  set className(value) {
    this.classList._sync(value);
    this.attrs.set("class", String(value));
  }

  getAttribute(name) {
    if (name === "class") return this.className;
    return this.attrs.has(name) ? this.attrs.get(name) : null;
  }

  setAttribute(name, value) {
    const stringValue = String(value);
    this.attrs.set(name, stringValue);
    if (name === "id") this.id = stringValue;
    if (name === "type") this.type = stringValue;
    if (name === "class") this.classList._sync(stringValue);
    if (name === "hidden") this.hidden = true;
    if (name === "disabled") this.disabled = true;
    if (name === "aria-label") this.ariaLabel = stringValue;
  }

  removeAttribute(name) {
    this.attrs.delete(name);
    if (name === "hidden") this.hidden = false;
    if (name === "disabled") this.disabled = false;
  }

  hasAttribute(name) {
    return this.attrs.has(name);
  }

  addEventListener(type, listener) {
    if (typeof listener !== "function") return;
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type, listener) {
    const set = this.listeners.get(type);
    if (set) set.delete(listener);
  }

  dispatchEvent(event) {
    return dispatchDomEvent(this, event);
  }

  click() {
    return this.dispatchEvent({ type: "click", target: this });
  }

  contains(node) {
    let current = node;
    while (current) {
      if (current === this) return true;
      current = current.parentNode || null;
    }
    return false;
  }

  matches(selector) {
    const parts = String(selector || "").split(",");
    for (const raw of parts) {
      const s = raw.trim();
      if (!s) continue;
      let remaining = s;
      let ok = true;
      const tagMatch = remaining.match(/^([a-zA-Z][a-zA-Z0-9:-]*)/);
      if (tagMatch) {
        if (this.tagName !== tagMatch[1].toUpperCase()) ok = false;
        remaining = remaining.slice(tagMatch[0].length);
      }
      const idMatch = remaining.match(/#([A-Za-z0-9_-]+)/);
      if (idMatch) {
        if (this.id !== idMatch[1]) ok = false;
        remaining = remaining.replace(idMatch[0], "");
      }
      for (const classMatch of Array.from(remaining.matchAll(/\.([A-Za-z0-9_-]+)/g))) {
        if (!this.classList.contains(classMatch[1])) ok = false;
      }
      remaining = remaining.replace(/\.[A-Za-z0-9_-]+/g, "");
      if (remaining.trim() !== "") ok = false;
      if (ok) return true;
    }
    return false;
  }

  closest(selector) {
    let current = this;
    while (current && current.nodeType === 1) {
      if (typeof current.matches === "function" && current.matches(selector)) {
        return current;
      }
      current = current.parentNode || null;
    }
    return null;
  }

  querySelector(selector) {
    if (this._doc && typeof selector === "string" && selector.startsWith("#")) {
      const element = this._doc.getElementById(selector.slice(1));
      return element && this.contains(element) ? element : null;
    }
    return null;
  }

  appendChild(node) {
    if (node.parentNode && typeof node.parentNode.removeChild === "function") {
      node.parentNode.removeChild(node);
    }
    node.parentNode = this;
    if (!node._doc) node._doc = this._doc;
    this.children.push(node);
    return node;
  }

  removeChild(node) {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
    if (node) node.parentNode = null;
    return node;
  }

  remove() {
    if (this.parentNode && typeof this.parentNode.removeChild === "function") {
      this.parentNode.removeChild(this);
    }
  }

  set innerHTML(html) {
    this._innerHTML = String(html);
    if (this._doc) this._doc._parseHtml(this._innerHTML, this);
  }

  get innerHTML() {
    return this._innerHTML;
  }
}

class FakeTextNode {
  constructor(text, doc = null) {
    this.nodeType = 3;
    this.nodeName = "#text";
    this.textContent = String(text ?? "");
    this._doc = doc;
    this.parentNode = null;
    this.children = [];
    this.listeners = new Map();
  }

  addEventListener(type, listener) {
    if (typeof listener !== "function") return;
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type, listener) {
    const set = this.listeners.get(type);
    if (set) set.delete(listener);
  }

  dispatchEvent(event) {
    return dispatchDomEvent(this, event);
  }

  click() {
    return this.dispatchEvent({ type: "click", target: this });
  }

  contains(node) {
    return node === this;
  }

  remove() {
    if (this.parentNode && typeof this.parentNode.removeChild === "function") {
      this.parentNode.removeChild(this);
    }
  }
}

function parseAttributes(attributeText) {
  const attrs = {};
  const attrRegex =
    /([a-zA-Z_:][a-zA-Z0-9_:.-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  let match;
  while ((match = attrRegex.exec(attributeText)) !== null) {
    const name = match[1];
    const value =
      match[2] !== undefined
        ? match[2]
        : match[3] !== undefined
          ? match[3]
          : match[4] !== undefined
            ? match[4]
            : "";
    attrs[name] = value;
  }
  return attrs;
}

class FakeDocument {
  constructor() {
    this.readyState = "complete";
    this.title = "";
    this.documentElement = { lang: "" };
    this._elementsById = new Map();
    this._allElements = [];
    this._createdInputs = [];
    this._clickedFileInputs = [];
    this._fileInputClickListeners = new Set();
    this.body = new FakeElement("body", {}, this);
    this.anchorFactory = null;
  }

  _parseHtml(html, target = this.body) {
    const container = target || this.body;
    this._elementsById.clear();
    this._allElements = [];
    for (const child of container.children.slice()) {
      if (child) child.parentNode = null;
    }
    container.children = [];
    const stack = [container];
    const appendText = (text) => {
      if (!text || !text.trim()) return;
      const parent = stack[stack.length - 1];
      parent.appendChild(new FakeTextNode(text, this));
    };
    const tagRegex = /<\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>/g;
    let match;
    let lastIndex = 0;
    while ((match = tagRegex.exec(html)) !== null) {
      appendText(html.slice(lastIndex, match.index));
      lastIndex = tagRegex.lastIndex;
      const closing = match[1] === "/";
      const tag = match[2].toLowerCase();
      const rawAttrs = match[3] || "";
      if (closing) {
        for (let i = stack.length - 1; i > 0; i -= 1) {
          if (stack[i].tagName && stack[i].tagName.toLowerCase() === tag) {
            stack.length = i;
            break;
          }
        }
        continue;
      }
      const attrs = parseAttributes(rawAttrs);
      const element = new FakeElement(tag, attrs, this);
      stack[stack.length - 1].appendChild(element);
      this._allElements.push(element);
      if (element.id && !this._elementsById.has(element.id)) {
        this._elementsById.set(element.id, element);
      }
      const selfClosing = /\/\s*$/.test(rawAttrs.trim()) || VOID_TAGS.has(tag);
      if (!selfClosing) {
        stack.push(element);
      }
    }
    appendText(html.slice(lastIndex));
  }

  getElementById(id) {
    return this._elementsById.get(id) || null;
  }

  querySelectorAll(selector) {
    const normalized = String(selector || "").trim();
    if (normalized === "[data-i18n]") {
      return this._allElements.filter((el) => el.attrs.has("data-i18n"));
    }
    if (normalized === "[data-i18n-version]") {
      return this._allElements.filter((el) => el.attrs.has("data-i18n-version"));
    }
    if (normalized === "[data-i18n-footer]") {
      return this._allElements.filter((el) => el.attrs.has("data-i18n-footer"));
    }
    return [];
  }

  createElement(tag) {
    const element = new FakeElement(tag, {}, this);
    if (String(tag).toLowerCase() === "input") {
      this._createdInputs.push(element);
    }
    if (String(tag).toLowerCase() === "a" && typeof this.anchorFactory === "function") {
      this.anchorFactory(element);
    }
    return element;
  }

  createTextNode(text) {
    return new FakeTextNode(text, this);
  }

  _recordFileInputClick(node, event) {
    if (!node || node.nodeType !== 1 || node.tagName !== "INPUT") return;
    if (node.type !== "file" && node.getAttribute("type") !== "file") return;
    this._clickedFileInputs.push(node);
    for (const listener of Array.from(this._fileInputClickListeners)) {
      listener(node, event);
    }
  }

  addEventListener() {}

  removeEventListener() {}

  execCommand() {
    return false;
  }
}

function snapshotGlobals(keys) {
  const snapshot = {};
  for (const key of keys) {
    snapshot[key] = Object.prototype.hasOwnProperty.call(globalThis, key)
      ? { present: true, value: globalThis[key] }
      : { present: false };
  }
  return snapshot;
}

function restoreGlobals(snapshot) {
  for (const [key, entry] of Object.entries(snapshot)) {
    if (entry.present) {
      globalThis[key] = entry.value;
    } else {
      delete globalThis[key];
    }
  }
}

async function waitFor(predicate, label, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const result = predicate();
    if (result) return result;
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
  throw new Error(`Timed out waiting for ${label}`);
}

/**
 * Mount the real restorer UI module against a fresh fake DOM.
 *
 * @param {{
 *   lang?: 'zh-CN' | 'en',
 *   showDirectoryPicker?: Function,
 *   showSaveFilePicker?: Function,
 *   isSecureContext?: boolean,
 *   workerSource?: string,
 * }} [options]
 */
async function mountWithLoader(options, loader) {
  const lang = options.lang === "en" ? "en" : "zh-CN";
  const doc = new FakeDocument();
  const nativeSetTimeout = globalThis.setTimeout;
  const nativeClearTimeout = globalThis.clearTimeout;
  const capturedLongTimeouts = [];
  const openPickerHandles = { current: null };

  const wrappedSetTimeout = (fn, delay, ...args) => {
    if (typeof delay === "number" && delay >= 60000) {
      capturedLongTimeouts.push(delay);
      return 0;
    }
    return nativeSetTimeout(fn, delay, ...args);
  };

  const windowObj = {
    location: { search: `?lang=${encodeURIComponent(lang)}`, hash: "" },
    addEventListener() {},
    removeEventListener() {},
  };
  if (options.supportsOpenPicker !== false) {
    windowObj.showOpenFilePicker = async function showOpenFilePicker() {
      if (!openPickerHandles.current) {
        const err = new Error("The user aborted a request.");
        err.name = "AbortError";
        throw err;
      }
      return openPickerHandles.current;
    };
  }
  if (typeof options.workerSource === "string") {
    windowObj.__APATE_WORKER_SOURCE__ = options.workerSource;
  }
  if (options.showDirectoryPicker) {
    windowObj.showDirectoryPicker = options.showDirectoryPicker;
  }
  if (options.showSaveFilePicker) {
    windowObj.showSaveFilePicker = options.showSaveFilePicker;
  }

  const keys = [
    "window",
    "document",
    "showDirectoryPicker",
    "showSaveFilePicker",
    "showOpenFilePicker",
    "isSecureContext",
    "setTimeout",
    "clearTimeout",
  ];
  const snapshot = snapshotGlobals(keys);

  globalThis.window = windowObj;
  globalThis.document = doc;
  globalThis.isSecureContext = options.isSecureContext !== false;
  globalThis.setTimeout = wrappedSetTimeout;
  globalThis.clearTimeout = nativeClearTimeout;
  if (typeof options.showDirectoryPicker === "function") {
    globalThis.showDirectoryPicker = options.showDirectoryPicker;
  } else {
    delete globalThis.showDirectoryPicker;
  }
  if (typeof options.showSaveFilePicker === "function") {
    globalThis.showSaveFilePicker = options.showSaveFilePicker;
  } else {
    delete globalThis.showSaveFilePicker;
  }
  delete globalThis.showOpenFilePicker;

  try {
    await loader();
  } catch (error) {
    restoreGlobals(snapshot);
    throw error;
  }

  if (!doc.getElementById("apate-app")) {
    restoreGlobals(snapshot);
    throw new Error("UI harness failed to mount #apate-app");
  }

  const get = (id) => {
    const el = doc.getElementById(id);
    if (!el) {
      throw new Error(`Missing UI element #${id}`);
    }
    return el;
  };

  async function waitForReady() {
    return waitFor(() => {
      if (!get("error-panel").hidden) return "invalid";
      if (!get("inspect-panel").hidden) return "ready";
      return null;
    }, "inspection ready");
  }

  async function waitForSaveOutcome() {
    return waitFor(() => {
      if (!get("error-panel").hidden) return "error";
      if (!get("cancelled-panel").hidden) return "cancelled";
      if (!get("success-panel").hidden) return "success";
      return null;
    }, "save outcome");
  }

  async function selectViaInput(file) {
    const input = get("file-input");
    input.files = [file];
    input.dispatchEvent({ type: "change" });
    return waitForReady();
  }

  async function selectViaPicker(file, sourceHandle = {}) {
    openPickerHandles.current = [
      {
        ...sourceHandle,
        kind: "file",
        name: sourceHandle.name || file.name || "source.bin",
        async getFile() {
          return file;
        },
      },
    ];
    get("pick-primary-btn").dispatchEvent({ type: "click" });
    return waitForReady();
  }

  function setOutputName(name) {
    const input = get("output-name-input");
    input.value = name;
    input.dispatchEvent({ type: "input" });
  }

  function clickCancel() {
    get("cancel-btn").dispatchEvent({ type: "click" });
  }

  async function save() {
    const button = get("save-btn");
    if (button.disabled) {
      throw new Error("save button is disabled");
    }
    button.dispatchEvent({ type: "click" });
    return waitForSaveOutcome();
  }

  function readPanels() {
    const error = {
      title: get("error-title").textContent,
      body: get("error-body").textContent,
      fileNoteHidden: get("error-file-note").hidden,
      fileNote: get("error-file-note").textContent,
      cleanupWarningHidden: get("error-cleanup-warning").hidden,
      cleanupWarningTitle: get("error-cleanup-warning-title").textContent,
      cleanupWarningBody: get("error-cleanup-warning-body").textContent,
      cleanupNote: get("error-cleanup-note").textContent,
    };
    const cancelled = {
      body: get("cancelled-body").textContent,
      cleanupWarningHidden: get("cancelled-cleanup-warning").hidden,
      cleanupWarningTitle: get("cancelled-cleanup-warning-title").textContent,
      cleanupWarningBody: get("cancelled-cleanup-warning-body").textContent,
    };
    const success = {
      title: get("success-title").textContent,
      subtitle: get("success-subtitle").textContent,
      directoryHidden: get("success-directory-row").hidden,
      directoryName: get("success-directory-name").textContent,
      outputName: get("success-output-name").textContent,
      outputBytes: get("success-output-bytes").textContent,
      saveMode: get("success-save-mode").textContent,
      shaValue: get("success-sha-value").textContent,
      shaCaveat: get("success-sha-caveat").textContent,
    };
    const blobLimit = {
      hidden: get("blob-limit-warning").hidden,
      body: get("blob-limit-warning-body").textContent,
      saveButtonDisabled: get("save-btn").disabled,
      saveButtonText: get("save-btn").textContent,
    };
    const inspect = {
      saveMode: get("meta-save-mode").textContent,
      originalSize: get("meta-original-size").textContent,
      outputSize: get("meta-output-size").textContent,
    };

    let phase = "idle";
    if (!get("error-panel").hidden) phase = "error";
    else if (!get("cancelled-panel").hidden) phase = "cancelled";
    else if (!get("success-panel").hidden) phase = "success";
    else if (!get("inspect-panel").hidden) phase = "ready";
    else if (!get("saving-panel").hidden) phase = "saving";

    const visibleText =
      phase === "error"
        ? [
            error.title,
            error.body,
            error.fileNoteHidden ? "" : error.fileNote,
            error.cleanupWarningHidden
              ? ""
              : `${error.cleanupWarningTitle} ${error.cleanupWarningBody}`,
            error.cleanupNote,
          ]
            .filter(Boolean)
            .join("\n")
        : phase === "cancelled"
          ? [
              cancelled.body,
              cancelled.cleanupWarningHidden
                ? ""
                : `${cancelled.cleanupWarningTitle} ${cancelled.cleanupWarningBody}`,
            ]
              .filter(Boolean)
              .join("\n")
          : phase === "success"
            ? [
                success.title,
                success.subtitle,
                success.directoryHidden ? "" : success.directoryName,
                success.outputName,
                success.outputBytes,
                success.saveMode,
                success.shaValue,
                success.shaCaveat,
              ]
                .filter(Boolean)
                .join("\n")
            : phase === "ready"
              ? [inspect.saveMode, inspect.originalSize, inspect.outputSize].join("\n")
              : "";

    return {
      lang: doc.documentElement.lang,
      phase,
      error,
      cancelled,
      success,
      blobLimit,
      inspect,
      visibleText,
    };
  }

  function toggleLanguage() {
    get("lang-toggle").dispatchEvent({ type: "click" });
    return readPanels();
  }

  function restore() {
    restoreGlobals(snapshot);
  }

  function onFileInputClick(callback) {
    if (typeof callback !== "function") return () => {};
    doc._fileInputClickListeners.add(callback);
    return () => {
      doc._fileInputClickListeners.delete(callback);
    };
  }

  function getClickedFileInputs() {
    return doc._clickedFileInputs.slice();
  }

  function getFileInputClickCount() {
    return doc._clickedFileInputs.length;
  }

  function resetClickedFileInputs() {
    doc._clickedFileInputs.length = 0;
  }

  function getCreatedFileInputs() {
    return doc._createdInputs.filter(
      (element) =>
        element.tagName === "INPUT" &&
        (element.type === "file" || element.getAttribute("type") === "file"),
    );
  }

  return {
    doc,
    window: windowObj,
    get,
    selectViaInput,
    selectViaPicker,
    setOutputName,
    clickCancel,
    save,
    readPanels,
    toggleLanguage,
    restore,
    capturedLongTimeouts,
    setAnchorFactory(factory) {
      doc.anchorFactory = factory;
    },
    onFileInputClick,
    getClickedFileInputs,
    getFileInputClickCount,
    resetClickedFileInputs,
    getCreatedFileInputs,
  };
}

export async function mountRestorerUi(options = {}) {
  return mountWithLoader(options, async () => {
    const moduleUrl = new URL("../../src/ui/app.js", import.meta.url).href;
    importSequence += 1;
    await import(`${moduleUrl}?ui-harness=${importSequence}`);
  });
}

export async function mountBundledRestorerUiFromHtml(offlineHtml, options = {}) {
  return mountWithLoader(options, async () => {
    const html = String(offlineHtml || "");
    const modsMarker = "const __mods = {";
    const modsStart = html.lastIndexOf(modsMarker);
    if (modsStart < 0) {
      throw new Error("Offline HTML must contain the bundled __mods registry");
    }
    const objStart = modsStart + "const __mods = ".length;
    const endMarker = "\n  };\n  const __cache = Object.create(null);";
    const objEnd = html.indexOf(endMarker, objStart);
    if (objEnd <= objStart) {
      throw new Error("Offline HTML must contain the end of the __mods registry");
    }
    const closingMarker = "\n  };";
    const objectText = html.slice(objStart, objEnd + closingMarker.length);
    const mods = new Function(`"use strict"; const __mods = ${objectText} return __mods;`)();
    const moduleCache = Object.create(null);
    const requireModule = (id) => {
      if (Object.prototype.hasOwnProperty.call(moduleCache, id)) {
        return moduleCache[id];
      }
      const factory = mods[id];
      if (typeof factory !== "function") {
        throw new Error(`Offline HTML bundle is missing module ${id}`);
      }
      const exp = Object.create(null);
      moduleCache[id] = exp;
      factory(requireModule, exp);
      return exp;
    };
    requireModule("ui/app.js");
  });
}
