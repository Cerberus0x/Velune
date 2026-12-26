function createViewer(root, entries, opts) {
  "use strict";

  var PAGE_SIZE = 50;
  var SVG_NS = document.getElementById("svgNamespace").namespaceURI;
  opts = opts || {};
  var en = !!opts.en;

  var T = en ? {
    files: "Files",
    searchPh: "Search files",
    all: "All files",
    parent: "Parent",
    preview: "Preview",
    verify: "Check all",
    lock: "Lock",
    exportSel: "Export selected",
    exportAll: "Export all",
    selectAll: "Select all",
    selectPage: "Select all on this page",
    clear: "Clear",
    noSelection: "No items selected",
    emptyT: "This folder is empty",
    emptyX: "This folder has no items.",
    noResT: "No results found",
    noResFor: "No results for",
    renamed: "Renamed",
    checkName: "Check name",
    was: "Was",
    emptyFolder: "Empty",
    prev: "Previous",
    next: "Next",
    name: "Name",
    results: "Search results",
    clearSearch: "Clear search",
    crumbs: "Breadcrumb",
    note: "Exported ZIPs are unencrypted, up to 128 MiB. Check your folder’s sync settings.",
    bidiTitle: "This name has special direction marks. Please check it carefully.",
    renamedTitle: "This name was changed for safety.",
    selectItem: "Select",
    selectFolder: "Select this folder and everything inside"
  } : {
    files: "文件",
    searchPh: "搜索文件",
    all: "全部文件",
    parent: "上一级",
    preview: "预览",
    verify: "核对全部",
    lock: "锁定",
    exportSel: "导出已选",
    exportAll: "导出全部",
    selectAll: "全选",
    selectPage: "全选本页",
    clear: "清除",
    noSelection: "还没选文件",
    emptyT: "这里还没有文件",
    emptyX: "这个文件夹里没有其他内容",
    noResT: "没找到文件",
    noResFor: "没找到",
    renamed: "已改名",
    checkName: "留意名称",
    was: "原名",
    emptyFolder: "空文件夹",
    prev: "上一页",
    next: "下一页",
    name: "名称",
    results: "搜索结果",
    clearSearch: "清除搜索",
    crumbs: "文件位置",
    note: "导出的 ZIP 没有加密，最多 128 MiB。请留意网盘自动同步",
    bidiTitle: "文件名的显示顺序可能有变化，请核对后再打开",
    renamedTitle: "导出时会使用新名称",
    selectItem: "选择",
    selectFolder: "选择此文件夹及其中全部内容"
  };

  var ICONS = {
    folder: [["path", { d: "M4 6.5A1.5 1.5 0 0 1 5.5 5h4l2 2h7A1.5 1.5 0 0 1 20 8.5v8A1.5 1.5 0 0 1 18.5 18h-13A1.5 1.5 0 0 1 4 16.5v-10z" }]],
    file: [["path", { d: "M7 3.5h6.5L18 8v12.5H7z" }], ["path", { d: "M13.5 3.5V8H18" }]],
    image: [["rect", { x: "3.5", y: "5", width: "17", height: "14", rx: "2" }], ["circle", { cx: "8.7", cy: "9.7", r: "1.35" }], ["path", { d: "M4.5 17.5l4.8-4.2 3.4 2.8 2.8-2.2 4 3.4" }]],
    audio: [["path", { d: "M9 18.2V5.8L19 4v11.2" }], ["circle", { cx: "6.4", cy: "18.2", r: "2.6" }], ["circle", { cx: "16.4", cy: "15.2", r: "2.6" }]],
    video: [["rect", { x: "3", y: "6.5", width: "18", height: "11", rx: "2" }], ["path", { d: "M10.2 9.8l4.8 2.2-4.8 2.2z" }]],
    text: [["path", { d: "M7 3.5h6.5L18 8v12.5H7z" }], ["path", { d: "M13.5 3.5V8H18" }], ["path", { d: "M9.5 12.5h5M9.5 16h5" }]],
    code: [["path", { d: "M7 3.5h6.5L18 8v12.5H7z" }], ["path", { d: "M13.5 3.5V8H18" }], ["path", { d: "M9.8 12l-2 1.8 2 1.8M14.2 12l2 1.8-2 1.8" }]],
    search: [["circle", { cx: "11", cy: "11", r: "6.2" }], ["path", { d: "M20 20l-4-4" }]],
    lock: [["rect", { x: "5", y: "10.5", width: "14", height: "9.5", rx: "2" }], ["path", { d: "M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" }], ["path", { d: "M12 14.5v2" }]],
    shield: [["path", { d: "M12 3.2l6.8 2.6v6.1c0 4.3-2.9 7.2-6.8 8.9-3.9-1.7-6.8-4.6-6.8-8.9V5.8z" }], ["path", { d: "M9 11.8l2.1 2.1 4-4.2" }]],
    download: [["path", { d: "M12 4v9.5m0 0L8.2 9.7M12 13.5l3.8-3.8" }], ["path", { d: "M4.5 16.5v2.7A1.8 1.8 0 0 0 6.3 21h11.4a1.8 1.8 0 0 0 1.8-1.8v-2.7" }]],
    eye: [["path", { d: "M3.5 12S6.2 6 12 6s8.5 6 8.5 6-3.2 6-8.5 6-8.5-6-8.5-6z" }], ["circle", { cx: "12", cy: "12", r: "2.6", fill: "currentColor", stroke: "none" }]],
    alert: [["path", { d: "M12 4.5L3.6 19.5h16.8z" }], ["path", { d: "M12 10v4.2m0 2.4v.3" }]],
    x: [["path", { d: "M6 6l12 12M18 6L6 18" }]],
    chevR: [["path", { d: "M9.5 5.5L15 12l-5.5 6.5" }]],
    chevL: [["path", { d: "M14.5 5.5L9 12l5.5 6.5" }]],
    parent: [["path", { d: "M9 5L4 10l5 5" }], ["path", { d: "M4 10h9a6 6 0 0 1 6 6v3" }]],
    info: [["circle", { cx: "12", cy: "12", r: "8.5" }], ["path", { d: "M12 11v5m0-8.5v.3" }]]
  };

  function icon(name, cls) {
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.7");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    if (cls) svg.setAttribute("class", "vv-icon " + cls);
    var shapes = ICONS[name] || ICONS.file;
    for (var i = 0; i < shapes.length; i++) {
      var shape = document.createElementNS(SVG_NS, shapes[i][0]);
      var attrs = shapes[i][1];
      for (var k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) shape.setAttribute(k, attrs[k]);
      }
      svg.appendChild(shape);
    }
    return svg;
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function toBigInt(v) {
    if (typeof v === "bigint") return v;
    if (typeof v === "number" && isFinite(v) && v >= 0) return BigInt(Math.floor(v));
    if (typeof v === "string" && /^[0-9]+$/.test(v)) {
      try { return BigInt(v); } catch (e) { return BigInt(0); }
    }
    return BigInt(0);
  }

  function formatSize(bytes) {
    var b = toBigInt(bytes);
    if (b < BigInt(1024)) return b.toString() + " B";
    var units = ["KB", "MB", "GB", "TB", "PB"];
    var value = Number(b) / 1024;
    var u = 0;
    while (value >= 1024 && u < units.length - 1) { value = value / 1024; u++; }
    var s = value >= 100 ? String(Math.round(value)) : value.toFixed(1);
    if (s.slice(-2) === ".0") s = s.slice(0, -2);
    return s + " " + units[u];
  }

  function fmtNum(n) {
    return Number(n).toLocaleString();
  }

  function itemsText(n) {
    if (en) return fmtNum(n) + (n === 1 ? " item" : " items");
    return fmtNum(n) + " 项";
  }

  if (!root || root.nodeType !== 1 || typeof document === "undefined") {
    return {
      busy: function () { return false; },
      destroy: function () {}
    };
  }

  function normSegs(p) {
    if (p == null) p = "";
    var parts = String(p).split("/");
    var out = [];
    for (var i = 0; i < parts.length; i++) {
      if (parts[i] === "" || parts[i] === ".") continue;
      out.push(parts[i]);
    }
    return out;
  }

  function lastSeg(segs) {
    return segs.length ? segs[segs.length - 1] : "";
  }

  var rootNode = {
    seg: "", parent: null, segs: [], children: new Map(), records: [], record: null,
    total: 0, descFiles: 0, descSize: BigInt(0), sel: 0, sorted: []
  };

  function makeNode(seg, parent) {
    return {
      seg: seg, parent: parent, segs: parent.segs.concat([seg]), children: new Map(),
      records: [], record: null, total: 0, descFiles: 0, descSize: BigInt(0), sel: 0, sorted: []
    };
  }

  var source = Array.isArray(entries) ? entries : [];
  var allRecords = [];
  var totalSize = BigInt(0);

  for (var ri = 0; ri < source.length; ri++) {
    var entry = source[ri] || {};
    if (!entry || typeof entry !== "object") entry = {};
    var nameFull = entry.name == null ? "" : String(entry.name);
    var destRaw = (entry.dest == null || entry.dest === "") ? nameFull : String(entry.dest);
    var destSegs = normSegs(destRaw);
    var nameSegs = normSegs(nameFull);
    var rec = {
      entry: entry,
      id: entry.id,
      bytes: toBigInt(entry.bytes),
      dir: !!entry.dir,
      bidi: !!entry.bidi,
      nameFull: nameFull,
      destFull: destSegs.join("/"),
      destSegs: destSegs,
      nameSegs: nameSegs,
      changed: destSegs.join("/") !== nameSegs.join("/"),
      destBase: lastSeg(destSegs),
      nameBase: lastSeg(nameSegs),
      node: null,
      _hay: (destRaw + "\n" + nameFull).toLowerCase()
    };
    if (!rec.dir) totalSize = totalSize + rec.bytes;
    allRecords.push(rec);
  }

  for (var ni = 0; ni < allRecords.length; ni++) {
    var node1 = rootNode;
    var r1 = allRecords[ni];
    for (var si = 0; si < r1.destSegs.length; si++) {
      var seg1 = r1.destSegs[si];
      if (!node1.children.has(seg1)) node1.children.set(seg1, makeNode(seg1, node1));
      node1 = node1.children.get(seg1);
    }
    node1.records.push(r1);
    if (!node1.record) node1.record = r1;
    r1.node = node1;
  }

  function isFolderNode(node) {
    if (!node || node === rootNode) return false;
    if (node.children.size > 0) return true;
    for (var i = 0; i < node.records.length; i++) {
      if (node.records[i].dir) return true;
    }
    return false;
  }

  function nodeCompare(a, b) {
    var af = isFolderNode(a);
    var bf = isFolderNode(b);
    if (af !== bf) return af ? -1 : 1;
    return a.seg.localeCompare(b.seg, undefined, { numeric: true, sensitivity: "base" });
  }

  function finalize(node) {
    var kids = Array.from(node.children.values());
    kids.sort(nodeCompare);
    node.sorted = kids;
    var total = node.records.length;
    var files = 0;
    var size = BigInt(0);
    for (var i = 0; i < node.records.length; i++) {
      if (!node.records[i].dir) { files++; size = size + node.records[i].bytes; }
    }
    for (var j = 0; j < kids.length; j++) {
      finalize(kids[j]);
      total = total + kids[j].total;
      files = files + kids[j].descFiles;
      size = size + kids[j].descSize;
    }
    node.total = total;
    node.descFiles = files;
    node.descSize = size;
  }
  finalize(rootNode);

  var searchOrder = allRecords.slice().sort(function (a, b) {
    if (a.dir !== b.dir) return a.dir ? -1 : 1;
    return a.destFull.localeCompare(b.destFull, undefined, { numeric: true, sensitivity: "base" });
  });

  var EXT = {
    jpg: "image", jpeg: "image", png: "image", gif: "image", webp: "image", avif: "image", bmp: "image", ico: "image",
    mp3: "audio", wav: "audio", ogg: "audio", oga: "audio", m4a: "audio", aac: "audio", flac: "audio", opus: "audio", mid: "audio", midi: "audio",
    mp4: "video", webm: "video", mov: "video", mkv: "video", m4v: "video", avi: "video",
    txt: "text", md: "text", markdown: "text", log: "text", text: "text",
    pdf: "pdf",
    js: "code", mjs: "code", cjs: "code", jsx: "code", ts: "code", tsx: "code",
    html: "code", htm: "code", xhtml: "code", xml: "code", css: "code", json: "code",
    php: "code", py: "code", sh: "code", rb: "code", java: "code", c: "code", cpp: "code", cs: "code", go: "code", rs: "code"
  };

  function extOf(rec) {
    var base = (rec && (rec.destBase || rec.nameBase)) || "";
    var dot = base.lastIndexOf(".");
    return dot > 0 ? base.slice(dot + 1).toLowerCase() : "";
  }

  function categoryOf(rec) {
    if (!rec) return "file";
    if (rec.dir) return "folder";
    return EXT[extOf(rec)] || "file";
  }

  function canPreview(rec) {
    if (!rec || rec.dir) return false;
    var c = categoryOf(rec);
    return c === "image" || c === "audio" || c === "video" || c === "text";
  }

  var state = {
    busy: false,
    destroyed: false,
    query: "",
    current: rootNode,
    page: 1,
    mode: "browse",
    viewItems: rootNode.sorted,
    selected: new Map(),
    selectedSize: BigInt(0)
  };

  var container = el("div", "vv");
  container.setAttribute("role", "region");
  container.setAttribute("aria-label", T.files);
  container.setAttribute("lang", en ? "en" : "zh-Hans");
  container.setAttribute("aria-busy", "false");

  var busyBar = el("div", "vv-busybar");
  busyBar.setAttribute("aria-hidden", "true");
  busyBar.appendChild(el("span", "vv-busybar-in"));
  container.appendChild(busyBar);

  var top = el("header", "vv-top");
  var brand = el("div", "vv-brand");
  var brandTile = el("span", "vv-brandtile");
  brandTile.appendChild(icon("folder"));
  brand.appendChild(brandTile);
  var brandText = el("div", "vv-brandtext");
  brandText.appendChild(el("div", "vv-title", T.files));
  var brandSub = el("span", "vv-sub", itemsText(allRecords.length) + (allRecords.length ? " · " + formatSize(totalSize) : ""));
  brandText.appendChild(brandSub);
  brand.appendChild(brandText);
  top.appendChild(brand);

  var actions = el("div", "vv-actions");

  function labeledButton(cls, iconName, label, isLock) {
    var b = el("button", "vv-btn " + cls);
    b.type = "button";
    if (isLock) b.setAttribute("data-vv-lock", "1");
    if (iconName) b.appendChild(icon(iconName));
    var s = el("span", "vv-btxt", label);
    b.appendChild(s);
    return { btn: b, label: s };
  }

  var verifyPart = labeledButton("vv-btn-ghost", "shield", T.verify, false);
  var verifyBtn = verifyPart.btn;
  var exportAllPart = labeledButton("vv-btn-ghost", "download", T.exportAll, false);
  var exportAllBtn = exportAllPart.btn;
  var exportSelBtn = el("button", "vv-btn vv-btn-primary");
  exportSelBtn.type = "button";
  exportSelBtn.setAttribute("aria-label", T.exportSel);
  exportSelBtn.appendChild(icon("download"));
  var exportSelLabel = el("span", "vv-btxt", T.exportSel);
  exportSelBtn.appendChild(exportSelLabel);
  var lockPart = labeledButton("vv-btn-lock", "lock", T.lock, true);
  var lockBtn = lockPart.btn;

  actions.appendChild(verifyBtn);
  actions.appendChild(exportAllBtn);
  actions.appendChild(exportSelBtn);
  actions.appendChild(lockBtn);
  top.appendChild(actions);
  container.appendChild(top);

  var navBar = el("div", "vv-nav");
  var parentBtn = el("button", "vv-btn vv-btn-mini vv-parent");
  parentBtn.type = "button";
  parentBtn.appendChild(icon("parent"));
  parentBtn.appendChild(el("span", "vv-btxt", T.parent));
  navBar.appendChild(parentBtn);
  var crumbsEl = el("nav", "vv-crumbs");
  crumbsEl.setAttribute("aria-label", T.crumbs);
  navBar.appendChild(crumbsEl);
  container.appendChild(navBar);

  var tools = el("div", "vv-tools");
  var searchWrap = el("label", "vv-search");
  var searchIc = el("span", "vv-searchic");
  searchIc.appendChild(icon("search"));
  searchWrap.appendChild(searchIc);
  var searchInput = el("input", "vv-searchin");
  searchInput.type = "text";
  searchInput.placeholder = T.searchPh;
  searchInput.setAttribute("aria-label", T.searchLbl || T.searchPh);
  searchInput.setAttribute("autocomplete", "off");
  searchInput.setAttribute("autocapitalize", "off");
  searchInput.spellcheck = false;
  searchWrap.appendChild(searchInput);
  var clearSearchBtn = el("button", "vv-iconbtn vv-searchclear");
  clearSearchBtn.type = "button";
  clearSearchBtn.appendChild(icon("x"));
  clearSearchBtn.setAttribute("aria-label", T.clearSearch);
  clearSearchBtn.title = T.clearSearch;
  clearSearchBtn.hidden = true;
  searchWrap.appendChild(clearSearchBtn);
  tools.appendChild(searchWrap);

  var selTools = el("div", "vv-seltools");
  var selectedEl = el("span", "vv-selected");
  selectedEl.setAttribute("aria-live", "polite");
  selTools.appendChild(selectedEl);
  var selectAllBtn = el("button", "vv-linkbtn", T.selectAll);
  selectAllBtn.type = "button";
  selTools.appendChild(selectAllBtn);
  var clearSelBtn = el("button", "vv-linkbtn vv-clearbtn", T.clear);
  clearSelBtn.type = "button";
  selTools.appendChild(clearSelBtn);
  tools.appendChild(selTools);
  container.appendChild(tools);

  var note = el("div", "vv-note");
  var noteIc = el("span", "vv-noteic");
  noteIc.appendChild(icon("info"));
  note.appendChild(noteIc);
  note.appendChild(el("span", "vv-notetxt", T.note));
  container.appendChild(note);

  var listWrap = el("div", "vv-listwrap");
  var listHead = el("div", "vv-listhead");
  var pageCb = el("input", "vv-check vv-pagecheck");
  pageCb.type = "checkbox";
  pageCb.setAttribute("aria-label", T.selectPage);
  pageCb.title = T.selectPage;
  pageCb.setAttribute("data-fk", "pagecb");
  listHead.appendChild(pageCb);
  listHead.appendChild(el("span", null));
  listHead.appendChild(el("span", "vv-headname", T.name));
  listHead.appendChild(el("span", "vv-headact", T.preview));
  listWrap.appendChild(listHead);
  var rowsEl = el("div", "vv-rows");
  listWrap.appendChild(rowsEl);
  container.appendChild(listWrap);

  var pager = el("div", "vv-pager");
  var rangeEl = el("span", "vv-range");
  rangeEl.setAttribute("aria-live", "polite");
  pager.appendChild(rangeEl);
  var pagerCtl = el("div", "vv-pagerctl");
  var prevBtn = el("button", "vv-btn vv-btn-mini vv-pagebtn");
  prevBtn.type = "button";
  prevBtn.appendChild(icon("chevL"));
  prevBtn.appendChild(el("span", "vv-btxt", T.prev));
  prevBtn.setAttribute("aria-label", T.prev);
  pagerCtl.appendChild(prevBtn);
  var pageEl = el("span", "vv-page");
  pageEl.setAttribute("aria-live", "polite");
  pagerCtl.appendChild(pageEl);
  var nextBtn = el("button", "vv-btn vv-btn-mini vv-pagebtn");
  nextBtn.type = "button";
  nextBtn.appendChild(icon("chevR"));
  nextBtn.appendChild(el("span", "vv-btxt", T.next));
  nextBtn.setAttribute("aria-label", T.next);
  pagerCtl.appendChild(nextBtn);
  pager.appendChild(pagerCtl);
  container.appendChild(pager);

  root.appendChild(container);

  function pageCount() {
    return Math.max(1, Math.ceil(state.viewItems.length / PAGE_SIZE));
  }

  function clampPage() {
    var pages = pageCount();
    if (state.page > pages) state.page = pages;
    if (state.page < 1) state.page = 1;
  }

  function getPageItems() {
    var start = (state.page - 1) * PAGE_SIZE;
    return state.viewItems.slice(start, start + PAGE_SIZE);
  }

  function computeView() {
    var q = state.query.trim().toLowerCase();
    if (q) {
      state.mode = "search";
      var out = [];
      for (var i = 0; i < searchOrder.length; i++) {
        if (searchOrder[i]._hay.indexOf(q) !== -1) out.push(searchOrder[i]);
      }
      state.viewItems = out;
    } else {
      state.mode = "browse";
      state.viewItems = state.current.sorted;
    }
  }

  function itemNode(it) {
    return state.mode === "search" ? it.node : it;
  }

  function itemRecord(it) {
    return state.mode === "search" ? it : itemNode(it).record;
  }

  function itemKey(it) {
    if (state.mode === "search") return "r" + String(it.id);
    return "n" + encodeURIComponent(itemNode(it).segs.join("/"));
  }

  function bump(rec, delta) {
    var n = rec.node;
    while (n) {
      n.sel = n.sel + delta;
      n = n.parent;
    }
  }

  function setSelected(rec, on) {
    var has = state.selected.has(rec.id);
    if (on && !has) {
      state.selected.set(rec.id, rec);
      if (!rec.dir) state.selectedSize = state.selectedSize + rec.bytes;
      bump(rec, 1);
    } else if (!on && has) {
      state.selected.delete(rec.id);
      if (!rec.dir) state.selectedSize = state.selectedSize - rec.bytes;
      bump(rec, -1);
    }
  }

  function collectRecords(node, out) {
    for (var i = 0; i < node.records.length; i++) out.push(node.records[i]);
    for (var j = 0; j < node.sorted.length; j++) collectRecords(node.sorted[j], out);
  }

  function expandItem(it, out) {
    var node = itemNode(it);
    if (isFolderNode(node)) {
      collectRecords(node, out);
    } else if (state.mode === "search") {
      out.push(it);
    } else {
      for (var i = 0; i < node.records.length; i++) out.push(node.records[i]);
    }
  }

  function expandItems(items) {
    var out = [];
    for (var i = 0; i < items.length; i++) expandItem(items[i], out);
    return out;
  }

  function toggleItems(items) {
    if (state.busy || state.destroyed || !items || !items.length) return;
    var fully = true;
    for (var i = 0; i < items.length; i++) {
      var n = itemNode(items[i]);
      if (!n || n.total === 0 || n.sel !== n.total) { fully = false; break; }
    }
    var on = !fully;
    var recs = expandItems(items);
    for (var j = 0; j < recs.length; j++) setSelected(recs[j], on);
    renderDynamic();
  }

  function clearSelection() {
    if (state.busy || state.destroyed || state.selected.size === 0) return;
    var recs = Array.from(state.selected.values());
    for (var i = 0; i < recs.length; i++) bump(recs[i], -1);
    state.selected.clear();
    state.selectedSize = BigInt(0);
    renderDynamic();
  }

  function goToNode(node) {
    if (state.busy || state.destroyed || !node) return;
    state.current = node;
    state.page = 1;
    if (state.query) {
      state.query = "";
      searchInput.value = "";
    }
    computeView();
    renderDynamic();
  }

  function goParent() {
    if (state.busy || state.destroyed) return;
    if (state.mode !== "search" && state.current.parent) goToNode(state.current.parent);
  }

  function clearSearch(focusIt) {
    if (state.busy || state.destroyed) return;
    state.query = "";
    searchInput.value = "";
    state.page = 1;
    computeView();
    renderDynamic();
    if (focusIt) {
      try { searchInput.focus(); } catch (e) {}
    }
  }

  function previewRecord(rec) {
    if (state.busy || state.destroyed || !rec || !canPreview(rec)) return;
    if (typeof opts.preview === "function") opts.preview(rec.entry);
  }

  function makeBadge(kind, label, title) {
    var b = el("span", "vv-badge vv-badge-" + kind);
    b.title = title;
    if (kind === "bidi") b.appendChild(icon("alert", "vv-badgeic"));
    b.appendChild(el("span", null, label));
    return b;
  }

  function metaPart(parent, text, changed, first) {
    if (!first) {
      var sep = el("span", "vv-msep", "·");
      sep.setAttribute("aria-hidden", "true");
      parent.appendChild(sep);
    }
    var s = el("span", "vv-mpart" + (changed ? " vv-mchanged" : ""), text);
    s.setAttribute("dir", "auto");
    parent.appendChild(s);
  }

  function createMeta(node, rec, folder) {
    var m = el("span", "vv-meta");
    var first = true;
    if (folder) {
      var desc = node.total - node.records.length;
      metaPart(m, desc === 0 ? T.emptyFolder : itemsText(desc), false, first);
      first = false;
      if (node.descSize > BigInt(0)) {
        metaPart(m, formatSize(node.descSize), false, first);
        first = false;
      }
    } else if (rec) {
      metaPart(m, formatSize(rec.bytes), false, first);
      first = false;
    }
    if (state.mode === "search" && rec && rec.destFull) {
      metaPart(m, rec.destFull, false, first);
      first = false;
    }
    if (rec && rec.changed) {
      metaPart(m, T.was + ": " + rec.nameFull, true, first);
      first = false;
    }
    return m;
  }

  function createRow(it) {
    var node = itemNode(it);
    var rec = itemRecord(it);
    var folder = isFolderNode(node);
    var row = el("div", "vv-row");
    if (node.total > 0 && node.sel === node.total) row.className = row.className + " vv-row-sel";
    else if (node.sel > 0) row.className = row.className + " vv-row-part";

    var displayName = folder ? node.seg : (rec ? rec.destBase : node.seg);

    var cb = el("input", "vv-check");
    cb.type = "checkbox";
    cb.checked = node.total > 0 && node.sel === node.total;
    cb.indeterminate = node.sel > 0 && !cb.checked;
    cb.disabled = state.busy;
    cb.setAttribute("aria-label", (folder ? T.selectFolder : T.selectItem) + " " + displayName);
    cb.setAttribute("data-fk", "cb:" + itemKey(it));
    cb.addEventListener("change", function () { toggleItems([it]); });
    row.appendChild(cb);

    var cat = folder ? "folder" : categoryOf(rec);
    var tile = el("span", "vv-tile vv-tile-" + cat);
    tile.appendChild(icon(cat === "pdf" ? "text" : cat));
    row.appendChild(tile);

    var previewable = !folder && canPreview(rec);
    var main;
    if (folder || previewable) {
      main = el("button", "vv-main");
      main.type = "button";
      main.setAttribute("data-fk", (folder ? "go:" : "pv:") + itemKey(it));
      main.addEventListener("click", function () {
        if (folder) goToNode(node);
        else previewRecord(rec);
      });
    } else {
      main = el("div", "vv-main");
    }

    var tl = el("span", "vv-titleline");
    var nm = el("span", "vv-name", displayName);
    nm.setAttribute("dir", "auto");
    var full = rec ? rec.destFull : node.segs.join("/");
    if (full) nm.title = full;
    tl.appendChild(nm);
    if (rec && rec.changed) tl.appendChild(makeBadge("renamed", T.renamed, T.renamedTitle));
    if (rec && rec.bidi) tl.appendChild(makeBadge("bidi", T.checkName, T.bidiTitle));
    main.appendChild(tl);
    main.appendChild(createMeta(node, rec, folder));
    row.appendChild(main);

    if (previewable) {
      var pb = el("button", "vv-act");
      pb.type = "button";
      pb.appendChild(icon("eye"));
      pb.appendChild(el("span", "vv-btxt", T.preview));
      var lbl = T.preview + " " + displayName;
      pb.setAttribute("aria-label", lbl);
      pb.title = lbl;
      pb.setAttribute("aria-disabled", String(state.busy));
      pb.setAttribute("data-fk", "preview:" + itemKey(it));
      pb.addEventListener("click", function () { previewRecord(rec); });
      row.appendChild(pb);
    } else {
      row.appendChild(el("span", "vv-actempty"));
    }
    return row;
  }

  function createEmpty() {
    var box = el("div", "vv-empty");
    var searching = state.mode === "search";
    var ic = el("span", "vv-emptyic");
    ic.appendChild(icon(searching ? "search" : "folder"));
    box.appendChild(ic);
    box.appendChild(el("div", "vv-emptyt", searching ? T.noResT : T.emptyT));
    var txt = el("div", "vv-emptyx");
    if (searching) txt.textContent = T.noResFor + " “" + state.query.trim() + "”";
    else txt.textContent = T.emptyX;
    box.appendChild(txt);
    return box;
  }

  function renderList() {
    rowsEl.textContent = "";
    if (state.viewItems.length === 0) {
      rowsEl.appendChild(createEmpty());
      return;
    }
    var items = getPageItems();
    for (var i = 0; i < items.length; i++) rowsEl.appendChild(createRow(items[i]));
  }

  function crumbButton(node, isCurrent) {
    var b = el("button", "vv-crumb" + (isCurrent ? " vv-crumb-cur" : ""));
    b.type = "button";
    b.disabled = state.busy;
    var label = node === rootNode ? T.all : node.seg;
    var s = el("span", "vv-crumbtxt", label);
    s.setAttribute("dir", "auto");
    b.appendChild(s);
    b.setAttribute("data-fk", "crumb:" + encodeURIComponent(node.segs.join("/")));
    if (isCurrent) b.setAttribute("aria-current", "page");
    b.addEventListener("click", function () { goToNode(node); });
    return b;
  }

  function renderCrumbs() {
    crumbsEl.textContent = "";
    if (state.mode === "search") {
      var lab = el("span", "vv-crumb vv-crumb-cur", T.results);
      lab.setAttribute("aria-current", "page");
      crumbsEl.appendChild(lab);
      var sep1 = el("span", "vv-crumbsep");
      sep1.appendChild(icon("chevR"));
      crumbsEl.appendChild(sep1);
      var chip = el("span", "vv-crumbchip", state.query.trim());
      chip.setAttribute("dir", "auto");
      crumbsEl.appendChild(chip);
      var clr = el("button", "vv-iconbtn vv-crumbclear");
      clr.type = "button";
      clr.appendChild(icon("x"));
      clr.setAttribute("aria-label", T.clearSearch);
      clr.title = T.clearSearch;
      clr.disabled = state.busy;
      clr.addEventListener("click", function () { clearSearch(true); });
      crumbsEl.appendChild(clr);
      return;
    }
    var chain = [];
    var n = state.current;
    while (n && n !== rootNode) {
      chain.unshift(n);
      n = n.parent;
    }
    var all = [rootNode].concat(chain);
    for (var i = 0; i < all.length; i++) {
      if (i > 0) {
        var sep = el("span", "vv-crumbsep");
        sep.setAttribute("aria-hidden", "true");
        sep.appendChild(icon("chevR"));
        crumbsEl.appendChild(sep);
      }
      crumbsEl.appendChild(crumbButton(all[i], all[i] === state.current));
    }
  }

  function selectedSummaryText() {
    if (state.selected.size === 0) return T.noSelection;
    if (en) return fmtNum(state.selected.size) + " selected · " + formatSize(state.selectedSize);
    return "已选 " + fmtNum(state.selected.size) + " 项 · " + formatSize(state.selectedSize);
  }

  function updateShellState() {
    selectedEl.textContent = selectedSummaryText();
    exportSelLabel.textContent = T.exportSel + " (" + fmtNum(state.selected.size) + ")";
    exportSelBtn.disabled = state.busy || state.selected.size === 0;
    exportAllBtn.disabled = state.busy || allRecords.length === 0;
    verifyBtn.disabled = state.busy || allRecords.length === 0;
    lockBtn.disabled = false;
    selectAllBtn.disabled = state.busy || state.viewItems.length === 0;
    clearSelBtn.hidden = state.selected.size === 0;
    clearSelBtn.disabled = state.busy || state.selected.size === 0;
    parentBtn.hidden = state.mode === "search" || state.current === rootNode;
    parentBtn.disabled = state.busy;
    searchInput.disabled = state.busy;
    clearSearchBtn.disabled = state.busy;
    clearSearchBtn.hidden = state.query.length === 0;

    var items = getPageItems();
    var any = false;
    var fully = items.length > 0;
    for (var i = 0; i < items.length; i++) {
      var nd = itemNode(items[i]);
      if (nd.sel > 0) any = true;
      if (nd.sel !== nd.total) fully = false;
    }
    pageCb.checked = fully;
    pageCb.indeterminate = any && !fully;
    pageCb.disabled = state.busy || items.length === 0;
  }

  function renderPagination() {
    var total = state.viewItems.length;
    var pages = pageCount();
    var start = total === 0 ? 0 : (state.page - 1) * PAGE_SIZE + 1;
    var end = Math.min(total, state.page * PAGE_SIZE);
    if (total === 0) {
      rangeEl.textContent = itemsText(0);
    } else if (en) {
      rangeEl.textContent = start + "–" + end + " of " + fmtNum(total);
    } else {
      rangeEl.textContent = start + "–" + end + " / 共 " + fmtNum(total) + " 项";
    }
    var pageLabel = en ? ("Page " + state.page + " of " + pages) : ("第 " + state.page + " / " + pages + " 页");
    pageEl.textContent = state.page + " / " + pages;
    pageEl.setAttribute("aria-label", pageLabel);
    prevBtn.disabled = state.busy || state.page <= 1;
    nextBtn.disabled = state.busy || state.page >= pages;
  }

  function renderDynamic() {
    if (state.destroyed) return;
    var fk = null;
    var active = document.activeElement;
    if (active && container.contains(active) && active.getAttribute) fk = active.getAttribute("data-fk");
    clampPage();
    renderCrumbs();
    updateShellState();
    renderList();
    renderPagination();
    if (fk) {
      var t = container.querySelector('[data-fk="' + fk + '"]');
      if (t && typeof t.focus === "function") {
        try { t.focus({ preventScroll: true }); } catch (e) {
          try { t.focus(); } catch (e2) {}
        }
      }
    }
  }

  verifyBtn.addEventListener("click", function () {
    if (state.busy || state.destroyed) return;
    if (typeof opts.verify === "function") opts.verify();
  });

  exportAllBtn.addEventListener("click", function () {
    if (state.busy || state.destroyed || allRecords.length === 0) return;
    if (typeof opts.save !== "function") return;
    var ids = [];
    for (var i = 0; i < allRecords.length; i++) ids.push(allRecords[i].id);
    opts.save(ids);
  });

  exportSelBtn.addEventListener("click", function () {
    if (state.busy || state.destroyed || state.selected.size === 0) return;
    if (typeof opts.save !== "function") return;
    opts.save(Array.from(state.selected.keys()));
  });

  lockBtn.addEventListener("click", function () {
    if (state.destroyed) return;
    if (typeof opts.lock === "function") opts.lock();
  });

  parentBtn.addEventListener("click", function () { goParent(); });
  selectAllBtn.addEventListener("click", function () { toggleItems(state.viewItems); });
  clearSelBtn.addEventListener("click", function () { clearSelection(); });
  pageCb.addEventListener("change", function () { toggleItems(getPageItems()); });

  prevBtn.addEventListener("click", function () {
    if (state.busy || state.page <= 1) return;
    state.page = state.page - 1;
    renderDynamic();
  });

  nextBtn.addEventListener("click", function () {
    if (state.busy || state.page >= pageCount()) return;
    state.page = state.page + 1;
    renderDynamic();
  });

  clearSearchBtn.addEventListener("click", function () { clearSearch(true); });

  function handleSearchInput() {
    if (state.busy || state.destroyed) return;
    state.query = searchInput.value;
    state.page = 1;
    computeView();
    renderDynamic();
  }
  searchInput.addEventListener("input", handleSearchInput);
  searchInput.addEventListener("keyup", handleSearchInput);

  searchInput.addEventListener("keydown", function (ev) {
    if (!ev) return;
    if (ev.key === "Enter") {
      if (ev.preventDefault) ev.preventDefault();
    } else if (ev.key === "Escape" && state.query) {
      if (ev.preventDefault) ev.preventDefault();
      clearSearch(true);
    }
  });

  computeView();
  renderDynamic();

  return {
    busy: function (flag) {
      if (state.destroyed) return false;
      if (arguments.length === 0) return state.busy;
      state.busy = !!flag;
      container.classList.toggle("vv-busy", state.busy);
      container.setAttribute("aria-busy", state.busy ? "true" : "false");
      renderDynamic();
      return state.busy;
    },
    destroy: function () {
      if (state.destroyed) return;
      state.destroyed = true;
      state.selected.clear();
      if (container.parentNode) container.parentNode.removeChild(container);
    }
  };
}

if (typeof window !== "undefined") {
  window.createViewer = createViewer;
}
