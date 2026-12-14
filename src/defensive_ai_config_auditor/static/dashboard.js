"use strict";
const $ = (id) => document.getElementById(id);
const all = (selector) => [...document.querySelectorAll(selector)];
const editor = $("configuration");
const languages = ["ru", "en", "de"];
let lang = "ru";
function t(label) {
  return label.split("|")[languages.indexOf(lang)] ?? label;
}
function make(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  element.className = className;
  return element;
}
function button(title, action, cls = "text-button") {
  const b = make("button", title, cls);
  b.type = "button";
  b.onclick = action;
  return b;
}
function on(id, fn) {
  $(id).addEventListener("click", fn);
}
function error(msg = "") {
  $("error").textContent = msg;
  $("error").hidden = !msg;
}
async function api(path, payload, timeout = 30000) {
  const options = { signal: AbortSignal.timeout(timeout) };
  if (payload)
    Object.assign(options, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  const response = await fetch("/api/" + path, options);
  if (!response.ok) throw new Error(String(response.status));
  return response.json();
}
function failure(e) {
  error(
    e.message === "413"
      ? t(
          "Суммарный размер запроса превышен.|Request too large.|Anfrage zu groß.",
        )
      : t(
          "Проверьте исходные данные и доступность сервера.|Check input and server availability.|Eingaben und Server prüfen.",
        ),
  );
}
const formats = {
  docker: [
    "Docker Compose",
    "compose.yaml",
    "services:\n  web:\n    image: example/web:1\n    privileged: true\n",
  ],
  nginx: [
    "Nginx",
    "nginx.conf",
    "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.2;\n    location / { autoindex on; }\n}",
  ],
  linux: [
    "Linux · SSH",
    "sshd_config",
    "PermitRootLogin yes\nPasswordAuthentication yes\n",
  ],
  systemd: [
    "systemd",
    "web.service",
    "[Service]\nExecStart=/opt/example\nPrivateTmp=no\n",
  ],
  permissions: [
    "Linux · chmod",
    "permissions.yaml",
    'path: /etc/example.conf\nmode: "0666"\n',
  ],
  kubernetes: [
    "Kubernetes",
    "pod.yaml",
    "kind: Pod\nspec:\n  hostNetwork: true\n",
  ],
  dockerfile: [
    "Dockerfile",
    "Dockerfile",
    "FROM example/app:latest\nUSER root\n",
  ],
  postgresql: ["PostgreSQL", "postgresql.conf", "ssl = off\n"],
  redis: ["Redis", "redis.conf", "protected-mode no\n"],
};
const pages = {
  overview: [
    "◫",
    "Обзор|Overview|Übersicht",
    "Сводка и динамика проверок|Activity and trends|Aktivität und Verlauf",
  ],
  workspace: [
    "⌘",
    "Анализ конфигурации|Configuration review|Konfiguration prüfen",
    "Настройки, риски и рекомендации по исправлению|Inspect settings, risks and recommendations|Einstellungen, Risiken und Empfehlungen",
  ],
  projects: [
    "▱",
    "Проекты|Projects|Projekte",
    "Группировка проверок по проектам|Group reviews by project|Prüfungen nach Projekt",
  ],
  history: [
    "◷",
    "История проверок|History|Verlauf",
    "Последние 500 сохранённых отчётов|Latest 500 saved reports|Letzte 500 gespeicherte Berichte",
  ],
  compare: [
    "⇄",
    "Сравнение|Compare|Vergleich",
    "Отчёты и изменения конфигурации|Reports and configuration changes|Berichte und Konfigurationsänderungen",
  ],
  catalog: [
    "≡",
    "Каталог правил|Rule catalog|Regelkatalog",
    "Выберите правила для текущего сеанса|Choose checks for this session|Regeln für diese Sitzung auswählen",
  ],
  lab: [
    "✧",
    "ИИ-лаборатория|AI lab|KI-Labor",
    "Помощник и независимое сравнение|Assistant and independent comparison|Assistent und unabhängiger Vergleich",
  ],
  settings: [
    "⚙",
    "Настройки|Settings|Einstellungen",
    "Язык, оформление и хранение данных|Language, theme and storage|Sprache, Design und Speicherung",
  ],
};
const levels = {
  all: "Все|All|Alle",
  high: "Высокий|High|Hoch",
  medium: "Средний|Medium|Mittel",
  low: "Низкий|Low|Niedrig",
};
const nameOf = (rule) => rule[lang] || rule.description;
const domain = () => $("domain").value;
const selection = () =>
  catalog
    .filter((r) => r.domain === domain() && !disabled.has(r.id))
    .map((r) => r.id);
let catalog = [],
  disabled = new Set(),
  files = [{ filename: "compose.yaml", text: "" }],
  index = 0,
  undo = null;
let report = null,
  signature = null,
  busy = false,
  filter = "all",
  lastTime = "",
  storage = false,
  records = [],
  archived = false;
let change = 0,
  active = 1,
  findingsByLine = new Set();
const severitySettings = new Map();
const overrides = () =>
  Object.fromEntries(
    selection()
      .filter((k) => severitySettings.has(k))
      .map((k) => [k, severitySettings.get(k)]),
  );
const state = () => JSON.stringify([domain(), files, selection(), overrides()]);
const current = () => !!report && !archived && signature === state();
const count = (txt) => new TextEncoder().encode(txt).length;
function sync() {
  const stale = report && !archived && !current();
  const status = busy
    ? "Проверяем…|Checking…|Prüfung…"
    : archived
      ? "Из истории|Saved report|Gespeichert"
      : stale
        ? "Устарело|Outdated|Veraltet"
        : report?.failed_files
          ? "Есть ошибки|Partial|Unvollständig"
          : report
            ? "Завершено|Completed|Fertig"
            : "Готово к работе|Ready|Bereit";
  $("analysis-status").textContent = $("result-state").textContent = t(status);
  $("stale-note").hidden = !stale;
  $("analysis-dot").classList.toggle(
    "online",
    current() && !busy && !report.failed_files,
  );
  $("export").disabled = !report || stale || busy;
  $("analyze").disabled = busy || !selection().length;
  $("domain-rules").textContent =
    t("Правила|Rules|Regeln") + " · " + selection().length + " ↗";
  $("undo-note").hidden = !undo;
  $("clear").disabled = !editor.value && files.length === 1;
  $("results-panel").setAttribute("aria-busy", String(busy));
  const fresh = current();
  for (const b of all(".line-link")) b.disabled = !fresh || busy;
  findingsByLine = new Set(
    current()
      ? report.reports
          .find((r) => r.file === files[index].filename)
          ?.findings.flatMap((f) => f.lines)
      : [],
  );
  paint();
  document.dispatchEvent(new Event("input-state"));
}
function paint() {
  const text = editor.value;
  const before = text.slice(0, editor.selectionStart);
  active = before.split("\n").length;
  $("cursor-position").textContent =
    active + " : " + (before.length - before.lastIndexOf("\n"));
  const lineHeight = parseFloat(getComputedStyle(editor).lineHeight);
  const first = Math.max(0, Math.floor((editor.scrollTop - 14) / lineHeight));
  const gutter = $("line-numbers");
  const lines = (text || editor.placeholder).split("\n");
  $("line-count").textContent =
    (text ? lines.length : 0) + " " + t("стр.|lines|Zeilen");
  gutter.style.width =
    Math.max(42, String(lines.length).length * 8 + 18) + "px";
  const fragment = document.createDocumentFragment(),
    highlighted = document.createDocumentFragment();
  for (
    let i = first;
    i <
    Math.min(
      lines.length,
      first + Math.ceil(editor.clientHeight / lineHeight) + 3,
    );
    i++
  ) {
    const number = make(
      "span",
      i + 1,
      findingsByLine.has(i + 1) ? "flagged" : active === i + 1 ? "current" : "",
    );
    number.style.top = 14 + i * lineHeight - editor.scrollTop + "px";
    fragment.append(number);
    if (!text) continue;
    const line = make("div", "", findingsByLine.has(i + 1) ? "flagged" : "");
    const parts =
      lines[i].length > 4000
        ? [lines[i]]
        : lines[i].split(
            /(#.*$|"[^"]*"|'[^']*'|\b(?:true|false|yes|no|on|off|\d+)\b|^[\w.-]+|[\w.-]+(?=\s*[:=]))/gi,
          );
    parts.forEach((v, n) => {
      if (v)
        line.append(
          n % 2
            ? make(
                "span",
                v,
                v.startsWith("#")
                  ? "comment"
                  : /^["']/.test(v)
                    ? "str"
                    : "keyword",
              )
            : document.createTextNode(v),
        );
    });
    highlighted.append(line);
  }
  gutter.replaceChildren(fragment);
  $("highlight").style.transform =
    "translate(" +
    -editor.scrollLeft +
    "px," +
    (first * lineHeight - editor.scrollTop) +
    "px)";
  $("highlight").replaceChildren(highlighted);
}
function showFile(i) {
  index = i;
  editor.value = files[i].text;
  $("filename").textContent = files[i].filename;
  $("filename").title = files[i].filename;
  $("tabs").replaceChildren(
    ...(files.length > 1
      ? files.map((f, n) =>
          button(
            f.filename,
            () => showFile(n),
            "filter" + (i === n ? " selected" : ""),
          ),
        )
      : []),
  );
  sync();
}
function replace(next) {
  undo = files.some((f) => f.text) ? { files, index } : null;
  files = next;
  change++;
  error();
  showFile(0);
}
function sample() {
  replace([{ filename: formats[domain()][1], text: formats[domain()][2] }]);
  editor.focus();
}
function jump(file, n) {
  if (!current()) return;
  showFile(files.findIndex((f) => f.filename === file));
  const lines = editor.value.split("\n"),
    start = lines.slice(0, n - 1).reduce((a, v) => a + v.length + 1, 0);
  editor.focus();
  editor.setSelectionRange(start, start + lines[n - 1].length);
  editor.scrollTop = Math.max(0, (n - 1) * 23 - editor.clientHeight / 2);
  editor.scrollLeft = 0;
  paint();
  editor.scrollIntoView({ block: "nearest" });
}
async function openFiles(items) {
  const revision = ++change,
    list = [...items];
  try {
    if (
      !list.length ||
      list.length > 20 ||
      list.some((f) => f.size > 1000000 || f.name.length > 255) ||
      new Set(list.map((f) => f.name)).size !== list.length
    )
      throw Error();
    const next = await Promise.all(
      list.map(async (f) => {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(
          await f.arrayBuffer(),
        );
        if (text.includes("\0") || !text.trim()) throw Error();
        return { filename: f.name, text: text.replace(/\r\n?/g, "\n") };
      }),
    );
    if (revision === change) replace(next);
  } catch {
    if (revision === change)
      error(
        t(
          "Нужны 1–20 непустых файлов UTF-8 с разными именами, до 1 МБ каждый.|Choose 1–20 distinct nonempty UTF-8 files, up to 1 MB each.|1–20 nicht leere UTF-8-Dateien mit verschiedenen Namen, jeweils bis 1 MB.",
        ),
      );
  }
}
editor.oninput = () => {
  change++;
  undo = null;
  files[index].text = editor.value;
  error();
  sync();
};
for (const ev of ["scroll", "click", "keyup", "select"])
  editor.addEventListener(ev, paint);
new ResizeObserver(paint).observe(editor);
$("domain").onchange = () => {
  change++;
  undo = null;
  if (
    files.length === 1 &&
    Object.values(formats).some((f) => f[1] === files[0].filename)
  )
    files[0].filename = formats[domain()][1];
  editor.placeholder = formats[domain()][2];
  showFile(index);
};
on("upload", () => $("file-input").click());
$("file-input").onchange = (e) => {
  if (e.target.files.length) openFiles(e.target.files);
  e.target.value = "";
};
for (const ev of ["dragover", "drop"])
  document.addEventListener(ev, (e) => {
    if (e.dataTransfer.types.includes("Files")) e.preventDefault();
  });
$("drop-zone").ondragover = (e) => {
  e.preventDefault();
  $("drop-zone").classList.add("dragging");
};
$("drop-zone").ondragleave = () => $("drop-zone").classList.remove("dragging");
$("drop-zone").ondrop = (e) => {
  e.preventDefault();
  $("drop-zone").classList.remove("dragging");
  openFiles(e.dataTransfer.files);
};
on("undo", () => {
  if (undo) {
    files = undo.files;
    const old = undo.index;
    undo = null;
    change++;
    showFile(old);
  }
});
on("clear", () => replace([{ filename: formats[domain()][1], text: "" }]));
on("sample", sample);
on("expand-editor", () =>
  $("expand-editor").setAttribute(
    "aria-pressed",
    String($("work-grid").classList.toggle("editor-wide")),
  ),
);
on("reanalyze", () => $("analysis-form").requestSubmit());
$("analysis-form").onkeydown = (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    $("analysis-form").requestSubmit();
  }
};

function recommendation(r) {
  const details = make("details");
  const link = make(
    "a",
    t("Документация|Documentation|Dokumentation") + " ↗",
    "text-button",
  );
  link.href = r.reference;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  details.append(
    make("summary", t("Рекомендация по исправлению|Remediation|Empfehlung")),
    make("p", r["advice_" + lang] || r.remediation),
    link,
  );
  return details;
}
function render() {
  const target = $("results"),
    rows =
      report?.reports.flatMap((r) =>
        r.findings.map((f) => ({ ...f, file: r.file })),
      ) || [];
  $("filters").replaceChildren(
    ...Object.entries(levels).map(([v, label]) =>
      button(
        t(label) +
          " " +
          (v === "all"
            ? rows.length
            : rows.filter((f) => f.severity === v).length),
        () => {
          filter = v;
          render();
        },
        "filter" + (filter === v ? " selected" : ""),
      ),
    ),
  );
  target.replaceChildren();
  if (!report) {
    const box = make("div", "", "empty-state"),
      art = make("div", "", "empty-illustration");
    art.append(
      make("span", "", "illustration-line"),
      make("span", "", "illustration-line"),
      make("span", "", "illustration-line"),
      make("span", "⌕", "illustration-search"),
    );
    const demo = button(
      t("Загрузить пример|Load example|Beispiel laden"),
      sample,
      "button secondary",
    );
    demo.id = "empty-sample";
    box.append(
      art,
      make(
        "h3",
        t(
          "Посмотрим, что в конфигурации|Review your configuration|Konfiguration prüfen",
        ),
      ),
      make(
        "p",
        t(
          "Добавьте файлы и запустите проверку или начните с примера.|Add files to start or try an example.|Dateien hinzufügen oder Beispiel ausprobieren.",
        ),
      ),
      demo,
    );
    target.append(box);
    return;
  }
  $("total").textContent = $("results-count").textContent = rows.length;
  for (const key of ["high", "medium", "low"])
    $(key).textContent = report.summary.by_severity[key];
  $("enabled").textContent = report.enabled_rules.length;
  $("metric-note").textContent =
    t("Файлов|Files|Dateien") +
    " · " +
    report.analyzed_files +
    "/" +
    report.matched_files;
  $("domain-note").textContent = formats[report.domain][0];
  $("result-subtitle").textContent =
    (report.matched_files === 1
      ? report.reports[0]?.file || report.errors[0]?.file
      : $("metric-note").textContent) +
    " · " +
    lastTime;
  const query = $("search").value.toLowerCase().trim();
  const shown = rows.filter(
    (f) =>
      (filter === "all" || f.severity === filter) &&
      [
        f.file,
        f.id,
        f.target,
        f.lines.join(" "),
        f.evidence,
        ...Object.values(catalog.find((r) => r.id === f.id) || {}),
      ]
        .join(" ")
        .toLowerCase()
        .includes(query),
  );
  const order = { high: 0, medium: 1, low: 2 };
  shown.sort(
    (a, b) =>
      ($("sort").value === "severity"
        ? order[a.severity] - order[b.severity]
        : 0) ||
      a.file.localeCompare(b.file) ||
      a.lines[0] - b.lines[0],
  );
  $("visible-count").textContent = shown.length + " / " + rows.length;
  for (const err of report.errors)
    target.append(make("div", err.file + " · " + err.error, "error"));
  if (!shown.length) {
    const empty = make("div", "", "empty-state");
    empty.append(
      make(
        "h3",
        rows.length
          ? t("Совпадений нет|No matches|Keine Treffer")
          : report.failed_files
            ? t("Проверка неполная|Partial review|Unvollständig")
            : t("Правила не выявили находок|No findings|Keine Befunde"),
      ),
    );
    if (rows.length)
      empty.append(
        button(t("Сбросить фильтры|Reset filters|Filter löschen"), () => {
          filter = "all";
          $("search").value = "";
          render();
        }),
      );
    target.append(empty);
  }
  for (const f of shown) {
    const r = catalog.find((rule) => rule.id === f.id) || f;
    const card = make("article", "", "finding risk-" + f.severity),
      top = make("div", "", "finding-top");
    top.append(
      make("h3", nameOf(r) || f.id),
      make("span", t(levels[f.severity]), "badge risk-" + f.severity),
    );
    card.append(
      top,
      make("p", f.id, "rule-id"),
      make(
        "p",
        [f.file, f.target, f.evidence].filter(Boolean).join(" · "),
        "evidence",
      ),
    );
    for (const n of f.lines) {
      const b = button("↗ " + n, () => jump(f.file, n), "line-link");
      b.disabled = archived || busy || signature === null;
      card.append(b);
    }
    if (r.reference) card.append(recommendation(r));
    else card.append(make("p", f.remediation));
    target.append(card);
  }
  sync();
}
function display(result, stored, stamp, time) {
  report = result;
  archived = stored;
  signature = stamp;
  lastTime = time;
  filter = "all";
  $("search").value = "";
  render();
  sync();
}
$("analysis-form").onsubmit = async (e) => {
  e.preventDefault();
  if (busy) return;
  const stamp = state(),
    started = performance.now();
  busy = true;
  error();
  sync();
  try {
    if (
      files.some(
        (f) =>
          !f.text.trim() || f.text.includes("\0") || count(f.text) > 1000000,
      )
    )
      throw Error("413");
    const payload = {
      files,
      domain: domain(),
      rules: selection(),
      overrides: overrides(),
      project: $("project").value,
      save: storage && $("save").checked,
    };
    const result = await api("batch", payload);
    if (!result.analyzed_files && report && !payload.save) {
      error(result.errors[0].error);
      return;
    }
    display(
      result,
      false,
      stamp,
      new Date().toLocaleTimeString(lang) +
        " · " +
        Math.round(performance.now() - started) +
        " ms",
    );
    if (result.history_id) await refresh();
  } catch (e) {
    failure(e);
  } finally {
    busy = false;
    sync();
  }
};
$("search").oninput = render;
$("sort").onchange = render;
function renderRules() {
  const d = $("catalog-domain").value,
    q = $("catalog-search").value.toLowerCase();
  const rules = catalog.filter(
    (r) =>
      (!d || d === r.domain) &&
      Object.values(r).join(" ").toLowerCase().includes(q),
  );
  $("catalog-count").textContent = rules.length + " / " + catalog.length;
  $("rules").replaceChildren();
  for (const r of rules) {
    const row = make("div", "", "policy"),
      toggle = make("input"),
      details = make("details", "", "rule"),
      summary = make("summary"),
      label = make("span", "", "rule-content");
    toggle.type = "checkbox";
    toggle.checked = !disabled.has(r.id);
    toggle.setAttribute("aria-label", r.id);
    toggle.onchange = () => {
      if (toggle.checked) disabled.delete(r.id);
      else disabled.add(r.id);
      sync();
    };
    label.append(
      make("span", nameOf(r), "rule-title"),
      make("span", r.id, "rule-id"),
    );
    summary.append(
      label,
      make("span", formats[r.domain][0], "rule-domain"),
      make("span", t(levels[r.severity]), "badge risk-" + r.severity),
      make("span", "⌄", "rule-chevron"),
    );
    const info = make("div", "", "rule-details");
    const action = recommendation(r);
    action.open = true;
    const level = make("select");
    level.setAttribute("aria-label", r.id + " severity");
    for (const key of ["high", "medium", "low"])
      level.add(
        new Option(t(levels[key]) + (key === r.severity ? " •" : ""), key),
      );
    level.value = severitySettings.get(r.id) || r.severity;
    const badge = summary.querySelector(".badge");
    const update = () => {
      badge.className = "badge risk-" + level.value;
      badge.textContent = t(levels[level.value]);
    };
    update();
    level.onchange = () => {
      if (level.value === r.severity) severitySettings.delete(r.id);
      else severitySettings.set(r.id, level.value);
      update();
      sync();
    };
    info.append(
      make("code", r.applies),
      make(
        "p",
        t(
          "Уровень риска для сеанса · по умолчанию •|Session severity · default •|Schweregrad für Sitzung · Standard •",
        ),
      ),
      level,
      action,
    );
    details.append(summary, info);
    row.append(toggle, details);
    $("rules").append(row);
  }
}
$("catalog-domain").onchange = renderRules;
$("catalog-search").oninput = renderRules;
on("reset-rules", () => {
  disabled.clear();
  severitySettings.clear();
  sync();
  renderRules();
});
function download(text, filename, mime) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = make("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
on("export", async () => {
  if ($("export").disabled) return;
  const type = $("format").value.toLowerCase(),
    selected = report;
  try {
    if (type === "pdf") {
      const print = $("print");
      print.replaceChildren(
        make("h1", "Config Auditor · " + formats[report.domain][0]),
        make(
          "p",
          $("metric-note").textContent +
            " · " +
            report.findings_count +
            " " +
            t("находок|findings|Befunde"),
        ),
      );
      for (const row of report.reports) {
        print.append(make("h2", row.file));
        for (const f of row.findings) {
          const r = catalog.find((item) => item.id === f.id) || f;
          print.append(
            make("h3", t(levels[f.severity]) + " · " + (nameOf(r) || f.id)),
            make(
              "p",
              [f.id, f.target, f.lines.join(", ")].filter(Boolean).join(" · "),
            ),
            make("p", r["advice_" + lang] || r.remediation),
          );
        }
      }
      for (const f of report.errors)
        print.append(make("p", f.file + " " + f.error));
      print.hidden = false;
      window.print();
      return;
    }
    const content =
      type === "json"
        ? report
        : (await api("export", { report, format: type })).content;
    if (selected === report && !$("export").disabled)
      download(
        type === "html" ? content : JSON.stringify(content, null, 2),
        "config-audit-report." + type,
        type === "html" ? "text/html" : "application/json",
      );
  } catch (e) {
    failure(e);
  }
});
function page() {
  const name = location.hash.slice(1);
  return Object.hasOwn(pages, name) ? name : "workspace";
}
function navigate() {
  const key = page();
  for (const section of all(".view")) section.hidden = section.id !== key;
  for (const item of all(".nav-item")) {
    item.classList.toggle("active", item.hash === "#" + key);
    if (item.classList.contains("active"))
      item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  $("current").textContent = $("page-title").textContent = t(pages[key][1]);
  $("subtitle").textContent = t(pages[key][2]);
  $("export-box").hidden = key !== "workspace";
  if (key === "catalog") renderRules();
  if (["overview", "projects", "history", "compare"].includes(key))
    renderHistory();
  if (key === "workspace") paint();
  window.scrollTo(0, 0);
}
function translate() {
  lang = $("language").value;
  document.documentElement.lang = lang;
  for (const el of all("[data-i]")) el.textContent = t(el.dataset.i);
  const nav = document.querySelector("nav");
  nav.replaceChildren();
  for (const [key, [icon, label]] of Object.entries(pages)) {
    const a = make("a", "", "nav-item");
    a.href = "#" + key;
    a.append(make("span", icon, "nav-icon"), make("span", t(label)));
    if (key === "catalog") a.append(make("span", catalog.length, "nav-count"));
    nav.append(a);
  }
  $("search").placeholder = $("catalog-search").placeholder = t(
    "Поиск…|Search…|Suchen…",
  );
  $("new-project").placeholder = t("Название проекта|Project name|Projektname");
  $("storage-hint").textContent = storage
    ? t(
        "Для записи отметьте «Сохранить отчёт» в редакторе.|Check Save report in the editor to persist results.|Bericht im Editor zum Speichern markieren.",
      )
    : t(
        "История выключена. Запустите панель с параметром ниже.|History disabled. Start the dashboard as shown below.|Verlauf aus. Starten Sie das Dashboard wie unten gezeigt.",
      );
  $("connection").textContent = catalog.length
    ? t("Сервер доступен|Connected|Verbunden")
    : t("Нет связи|Offline|Offline");
  $("connection-dot").classList.toggle("online", !!catalog.length);
  $("project-filter").options[0].text = t(
    "Все проекты|All projects|Alle Projekte",
  );
  $("catalog-domain").options[0].text = t(
    "Все форматы|All formats|Alle Formate",
  );
  document.dispatchEvent(new Event("translate"));
  render();
  sync();
  navigate();
}
$("language").onchange = translate;
on("theme", () => {
  const dark = document.documentElement.classList.toggle("dark");
  $("theme").textContent = dark ? "☀" : "☾";
  $("theme").setAttribute("aria-pressed", String(dark));
});
window.addEventListener("hashchange", () => {
  error();
  navigate();
});

function useProject(name) {
  if (!name.trim()) return;
  $("project").value = name.trim();
  $("save").checked = storage;
  location.hash = "workspace";
}
function renderHistory() {
  const target = $("history-content"),
    projects = $("projects-content"),
    overview = $("overview-content");
  const filter = $("project-filter").value;
  target.replaceChildren();
  projects.replaceChildren();
  overview.replaceChildren();
  const names = [...new Set(records.map((r) => r.project))];
  for (const name of names) {
    const rows = records.filter((r) => r.project === name);
    const box = make("div", "", "panel box");
    box.append(
      make("h2", name),
      make(
        "p",
        t("Проверок|Runs|Prüfungen") +
          " · " +
          rows.length +
          "   /   " +
          new Date(rows[0].created).toLocaleString(lang),
      ),
      button(
        t("Новая проверка|New review|Neue Prüfung"),
        () => useProject(name),
        "button secondary",
      ),
      button(t("История|History|Verlauf") + " →", () => {
        $("project-filter").value = name;
        location.hash = "history";
      }),
    );
    projects.append(box);
  }
  for (const row of records.filter((r) => !filter || r.project === filter)) {
    const card = make("div", "", "panel box");
    card.append(
      make(
        "h2",
        "#" + row.id + " · " + row.project + " / " + formats[row.domain][0],
      ),
      make(
        "p",
        [
          new Date(row.created).toLocaleString(lang),
          t("Файлов|Files|Dateien") + " " + row.files,
          t("Находок|Findings|Befunde") + " " + row.total,
          t("Ошибок|Errors|Fehler") + " " + row.failed,
        ].join(" · "),
      ),
      button(
        t("Открыть отчёт|Open report|Bericht öffnen"),
        async () => {
          try {
            const item = await api("load", { id: row.id });
            display(
              item.report,
              true,
              null,
              new Date(row.created).toLocaleString(lang),
            );
            location.hash = "workspace";
          } catch (e) {
            failure(e);
          }
        },
        "button secondary",
      ),
      button(t("Удалить|Delete|Löschen"), async () => {
        if (
          !confirm(
            t(
              "Удалить сохранённый отчёт?|Delete saved report?|Bericht löschen?",
            ),
          )
        )
          return;
        try {
          await api("delete", { id: row.id, confirm: true });
          await refresh();
        } catch (e) {
          failure(e);
        }
      }),
    );
    target.append(card);
  }
  if (report) {
    const box = make("div", "", "panel box");
    box.append(
      make(
        "h2",
        t("Последний открытый отчёт|Current report|Aktueller Bericht"),
      ),
    );
    for (const level of ["high", "medium", "low"]) {
      const n = report.summary.by_severity[level],
        bar = make("progress");
      bar.max = report.findings_count || 1;
      bar.value = n;
      box.append(make("p", t(levels[level]) + " · " + n), bar);
    }
    overview.append(box);
  }
  if (records.length) {
    const box = make("div", "", "panel box");
    box.append(
      make(
        "h2",
        names.length +
          " " +
          t("проектов|projects|Projekte") +
          " · " +
          records.length +
          " " +
          t("проверок|runs|Prüfungen"),
      ),
      make(
        "p",
        t(
          "Число находок за последние 20 проверок|Findings in the last 20 runs|Befunde der letzten 20 Prüfungen",
        ),
      ),
    );
    const chart = make("div", "", "trend");
    const recent = records.slice(0, 20).reverse(),
      max = Math.max(1, ...recent.map((r) => r.total));
    for (const row of recent) {
      const bar = make("div", row.total);
      bar.title =
        "#" +
        row.id +
        " · " +
        row.project +
        " · " +
        new Date(row.created).toLocaleString(lang);
      bar.style.height = 22 + (100 * row.total) / max + "px";
      chart.append(bar);
    }
    box.append(chart);
    overview.append(box);
  } else {
    for (const section of [overview, target, projects]) {
      const box = make("div", "", "panel box");
      box.append(
        make(
          "p",
          storage
            ? t(
                "Сохранённых отчётов пока нет.|No saved reports yet.|Noch keine gespeicherten Berichte.",
              )
            : $("storage-hint").textContent,
        ),
      );
      if (!storage)
        box.append(
          make("code", "da-config-dashboard --history audits.sqlite3"),
        );
      section.append(box);
    }
  }
  $("compare-run").disabled = records.length < 2;
}
async function refresh() {
  records = storage ? (await api("history", {})).items : [];
  const projects = [...new Set(records.map((r) => r.project))];
  $("project-list").replaceChildren(
    ...projects.map((name) => new Option(name, name)),
  );
  $("project-filter").replaceChildren(
    new Option(t("Все проекты|All projects|Alle Projekte"), ""),
    ...projects.map((name) => new Option(name, name)),
  );
  for (const id of ["before", "after"])
    $(id).replaceChildren(
      ...records.map(
        (r) =>
          new Option(
            "#" +
              r.id +
              " · " +
              r.project +
              " / " +
              formats[r.domain][0] +
              " · " +
              new Date(r.created).toLocaleString(lang),
            r.id,
          ),
      ),
    );
  if (records.length > 1) $("before").selectedIndex = 1;
  $("comparison").replaceChildren();
  renderHistory();
}
on("compare-run", async () => {
  const output = $("comparison");
  output.replaceChildren();
  try {
    const result = await api("compare", {
      id: +$("after").value,
      before: +$("before").value,
    });
    const states = {
      new: "Новые|New|Neu",
      unchanged: "Остались|Unchanged|Unverändert",
      resolved: "Устранены|Resolved|Behoben",
      unknown: "Не проверены|Unknown|Unbekannt",
    };
    for (const [state, title] of Object.entries(states)) {
      const rows =
        result.baseline[state + "_findings"] ||
        result.reports.flatMap((r) =>
          r.findings
            .filter((f) => f.baseline_state === state)
            .map((f) => ({ ...f, file: r.file })),
        );
      output.append(make("h3", t(title) + " · " + rows.length));
      for (const row of rows)
        output.append(
          make(
            "p",
            [row.file, row.target, row.id || row.finding_id]
              .filter(Boolean)
              .join(" / "),
          ),
        );
    }
  } catch {
    output.textContent = t(
      "Несовместимые отчёты или неполная исходная проверка.|Incompatible reports or incomplete baseline.|Inkompatible Berichte oder unvollständige Basis.",
    );
  }
});
function showDiff(output, body) {
  output.replaceChildren();
  if (!body)
    output.textContent = t("Нет изменений|No changes|Keine Änderungen");
  else
    for (const line of body.split("\n"))
      output.append(
        make(
          "div",
          line,
          line.startsWith("+") ? "plus" : line.startsWith("-") ? "minus" : "",
        ),
      );
}
on("show-diff", async () => {
  try {
    showDiff(
      $("diff"),
      (await api("diff", { before: $("left").value, after: $("right").value }))
        .diff,
    );
  } catch (e) {
    failure(e);
  }
});
on("copy-current", () => {
  $("left").value = editor.value;
  $("diff").replaceChildren();
});
for (const k of ["left", "right"])
  $(k).oninput = () => $("diff").replaceChildren();
on("create-project", () => useProject($("new-project").value));
on("refresh", () => refresh().catch(failure));
$("project-filter").onchange = renderHistory;
let scores = null;
function renderMetrics() {
  const target = $("metrics");
  target.replaceChildren();
  $("bench-export").hidden = !scores;
  if (!scores) return;
  target.append(
    make(
      "p",
      scores.case_count +
        " · " +
        scores.split +
        " · SHA-256 " +
        scores.dataset_sha256,
    ),
  );
  const table = make("table"),
    head = table.createTHead().insertRow();
  const columns = [
    "precision",
    "recall",
    "f1",
    "coverage",
    "false_positive_rate",
    "abstained",
    "missing",
    "errors",
    "duration_ms",
    "cost_usd",
  ];
  for (const label of [
    "Модель|Model|Modell",
    "Формат|Format|Format",
    "Precision",
    "Recall",
    "F1",
    "Охват|Coverage|Abdeckung",
    "FPR",
    "Отказы|Abstained|Enthaltungen",
    "Пропуски|Missing|Fehlend",
    "Ошибки|Errors|Fehler",
    "ms",
    "USD",
  ])
    head.append(make("th", t(label)));
  const body = table.createTBody();
  for (const [name, run] of Object.entries(scores.runs)) {
    for (const [domain, metrics] of [
      ["Σ", run.metrics],
      ...Object.entries(run.metrics.by_domain),
    ]) {
      const row = body.insertRow();
      for (const value of [name, domain, ...columns.map((k) => metrics[k])])
        row.insertCell().textContent = value ?? "—";
    }
  }
  target.append(table);
}
function invalidateScores() {
  scores = null;
  renderMetrics();
}
$("split").onchange = invalidateScores;
$("prediction-files").onchange = invalidateScores;
document.addEventListener("translate", renderMetrics);
on("bench-export", () => {
  if (scores)
    download(
      JSON.stringify(scores, null, 2),
      "benchmark.json",
      "application/json",
    );
});
on("score", async () => {
  invalidateScores();
  error();
  const inputs = [...$("prediction-files").files],
    runs = Object.create(null),
    split = $("split").value;
  $("score").disabled =
    $("split").disabled =
    $("prediction-files").disabled =
      true;
  try {
    if (inputs.length > 5) throw Error();
    for (const file of inputs) {
      if (file.size > 1000000 || Object.hasOwn(runs, file.name)) throw Error();
      const predictions = JSON.parse(await file.text());
      if (!Array.isArray(predictions)) throw Error();
      runs[file.name] = predictions.map(({ notes, ...entry }) => entry);
    }
    scores = await api("benchmark", { runs, split });
    renderMetrics();
  } catch {
    error(
      t(
        "Проверьте выборку и формат файлов прогнозов.|Check split and predictions format.|Teilmengen und Vorhersageformat prüfen.",
      ),
    );
  } finally {
    $("score").disabled =
      $("split").disabled =
      $("prediction-files").disabled =
        false;
  }
});
let models = [],
  prepared = [],
  draft = null,
  revision = 0,
  pending = false,
  labStamp = "";
function resetReview(force = false) {
  const next = JSON.stringify([change, index, domain(), selection(), lang]);
  if (!force && labStamp === next) return;
  revision++;
  prepared = [];
  draft = null;
  labStamp = next;
  $("previews").replaceChildren();
  $("ai-results").replaceChildren();
  $("patch").replaceChildren();
  $("accept").hidden = true;
  $("consent").checked = false;
  $("send").disabled = true;
  $("confirmation").hidden = true;
  $("active-file").textContent = files[index].filename;
  $("models").hidden = $("mode").value === "standard";
  $("models-hint").textContent = $("models").hidden
    ? t("Без передачи модели|No model transfer|Keine Modellanfrage")
    : models.length
      ? t("Выберите модели|Select models|Modelle auswählen")
      : t(
          "Модели не настроены. См. настройки.|No models configured. See settings.|Keine Modelle konfiguriert. Siehe Einstellungen.",
        );
}
document.addEventListener("health", (event) => {
  models = event.detail.models || [];
  $("models").replaceChildren();
  for (const name of models) {
    const label = make("label"),
      input = make("input");
    input.type = "checkbox";
    input.value = name;
    input.onchange = () => resetReview(true);
    label.append(input, document.createTextNode(" " + name));
    $("models").append(label);
  }
  resetReview(true);
});
$("mode").onchange = () => resetReview(true);
document.addEventListener("input-state", () => resetReview());
document.addEventListener("translate", () => resetReview(true));
on("preview", async () => {
  if (pending) return;
  resetReview(true);
  const marker = revision,
    mode = $("mode").value,
    selected = all("#models input:checked").map((i) => i.value);
  const input = { domain: domain(), rules: selection(), files: [files[index]] };
  try {
    if (
      mode !== "standard" &&
      (!selected.length || (mode === "assist" && selected.length !== 1))
    ) {
      $("previews").textContent = t(
        "Выберите одну модель для помощника или несколько для сравнения.|Select one assistant or multiple models to compare.|Ein Assistenzmodell oder mehrere zum Vergleich auswählen.",
      );
      return;
    }
    const report = await api("batch", input);
    if (marker !== revision) return;
    if (report.failed_files) throw Error();
    const keys = report.reports[0].findings.map((f) => f.id);
    $("previews").append(
      make("h3", t("Правила|Rules|Regeln") + " · " + keys.length),
      make("code", keys.join(", ")),
    );
    if (mode === "standard") return;
    for (const model of selected) {
      const packet = await api("preview", {
        model,
        domain: domain(),
        text: editor.value,
        rules: selection(),
        language: lang,
        mode,
      });
      if (marker !== revision) return;
      prepared.push(packet);
      const review = make("details");
      review.open = true;
      review.append(
        make("summary", model),
        make(
          "pre",
          packet.request.messages
            .map(
              (m) =>
                m.role +
                "\n" +
                (m.role === "user"
                  ? JSON.stringify(JSON.parse(m.content), null, 2)
                  : m.content),
            )
            .join("\n\n"),
        ),
      );
      $("previews").append(review);
    }
    $("confirmation").hidden = false;
  } catch (e) {
    failure(e);
  }
});
$("consent").onchange = () => {
  $("send").disabled = !$("consent").checked || pending;
};
on("send", async () => {
  if (pending || !$("consent").checked || !prepared.length) return;
  const marker = revision,
    queue = prepared;
  pending = true;
  $("preview").disabled = true;
  $("confirmation").hidden = true;
  try {
    for (const packet of queue) {
      if (marker !== revision) break;
      const title = make("h3", packet.request.model + " …");
      $("ai-results").append(title);
      try {
        const data = await api("review", { ...packet, confirm: true }, 100000);
        if (marker !== revision) break;
        const result = data.result;
        title.textContent =
          data.model +
          " · " +
          (result.decision === "insufficient_context"
            ? t("Недостаточно данных|Insufficient context|Kontext fehlt")
            : Math.round(100 * result.confidence) + "%");
        $("ai-results").append(
          make("code", result.finding_ids.join(", ")),
          make("p", result.explanation),
          make("p", result.recommendation),
          make(
            "small",
            data.duration_ms +
              " ms · " +
              data.input_tokens +
              " / " +
              data.output_tokens +
              " tokens · USD " +
              (data.cost_usd ?? "—"),
          ),
        );
      } catch {
        title.textContent =
          packet.request.model +
          " · " +
          t(
            "Нет корректного ответа|Invalid or missing response|Keine gültige Antwort",
          );
      }
    }
  } finally {
    pending = false;
    $("preview").disabled = false;
    prepared = [];
  }
});
on("proposal", async () => {
  const marker = revision,
    before = editor.value;
  try {
    const reply = await api("proposal", {
      text: before,
      domain: domain(),
      rules: selection(),
    });
    const result = await api("diff", { before, after: reply.text });
    if (marker !== revision) return;
    draft = reply.text;
    showDiff($("patch"), result.diff);
    $("accept").hidden = !result.diff;
  } catch (e) {
    failure(e);
  }
});
on("accept", () => {
  if (
    !draft ||
    !confirm(
      t(
        "Изменить только текущий текст в редакторе?|Update editor text only?|Nur den Text im Editor ändern?",
      ),
    )
  )
    return;
  undo = { files, index };
  files = files.map((f, n) => (n === index ? { ...f, text: draft } : f));
  change++;
  showFile(index);
  location.hash = "workspace";
});

async function initialize() {
  try {
    const [health, data] = await Promise.all([api("health"), api("rules")]);
    catalog = data.rules;
    storage = health.history;
    $("save-line").hidden = !storage;
    document.dispatchEvent(new CustomEvent("health", { detail: health }));
    await refresh();
    error();
  } catch (e) {
    failure(e);
    $("error").append(button("↻", initialize));
  }
  translate();
}
$("catalog-domain").add(new Option("", ""));
$("project-filter").add(new Option("", ""));
for (const [d, settings] of Object.entries(formats)) {
  $("domain").add(new Option(settings[0], d));
  $("catalog-domain").add(new Option(settings[0], d));
}
editor.placeholder = formats[domain()][2];
initialize();
