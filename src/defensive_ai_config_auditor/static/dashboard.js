'use strict';
const $ = (id) => document.getElementById(id);
const MAX_BYTES = 1000000;
const samples = {
  docker: 'services:\n  app:\n    image: nginx:alpine\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n',
  nginx: 'server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n    location / {\n        autoindex on;\n    }\n}\n',
  linux: '# SSH server configuration\nPermitRootLogin yes\nPasswordAuthentication yes\n'
};
const filenames = {docker: 'compose.yaml', nginx: 'nginx.conf', linux: 'sshd_config'};
const domains = {docker: 'Docker Compose', nginx: 'Nginx', linux: 'Linux · SSH'};
const localized = {
  'privileged-container': {
    title: 'Контейнер с расширенными привилегиями',
    description: 'Сервис явно включает привилегированный режим.',
    remediation: 'Уберите privileged и предоставьте только те отдельные возможности, необходимость которых подтверждена.'
  },
  'writable-docker-socket': {
    title: 'Доступ к Docker socket на запись',
    description: 'Docker socket подключён без режима только для чтения.',
    remediation: 'Уберите подключение socket или используйте посредник с узкими полномочиями и аутентификацией.'
  },
  'root-user-default': {
    title: 'Запуск от root или без явного пользователя',
    description: 'Сервис использует root или не задаёт пользователя явно.',
    remediation: 'Задайте проверенные UID и GID пользователя без root-прав, совместимые с необходимым доступом к файлам.'
  },
  'writable-root-filesystem': {
    title: 'Корневая файловая система доступна на запись',
    description: 'Сервис явно не включает режим корневой файловой системы только для чтения.',
    remediation: 'Задайте read_only: true и объявите только необходимые подключения с доступом на запись.'
  },
  'legacy-tls-protocols': {
    title: 'Включены устаревшие версии TLS',
    description: 'Действующая директива ssl_protocols разрешает TLS 1.0 или 1.1.',
    remediation: 'Разрешите современные версии TLS, одобренные в вашей организации: как правило, TLSv1.2 и TLSv1.3.'
  },
  'directory-listing-enabled': {
    title: 'Включён просмотр содержимого каталогов',
    description: 'Действующая директива включает autoindex.',
    remediation: 'Отключите autoindex, если просмотр каталогов не является явным и проверенным требованием.'
  },
  'root-password-ssh-login': {
    title: 'Разрешён вход root по паролю',
    description: 'Одновременно разрешены прямой вход root и аутентификация по паролю.',
    remediation: 'Запретите прямой вход root. Используйте именные учётные записи с контролируемым повышением прав.'
  }
};
const severityLabels = {high: 'Высокий риск', medium: 'Средний риск', low: 'Низкий риск'};
let report = null;
let catalog = [];
let filter = 'all';
let catalogFilter = 'all';
let snapshot = null;
let busy = false;
let stale = false;
let fileReadVersion = 0;
let undoSnapshot = null;
let lineCount = 0;
let activeLine = 1;
let initialization = null;
const editor = $('configuration');

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}
function plural(value, forms) {
  const remainder = value % 100;
  return forms[remainder >= 11 && remainder <= 14 ? 2 : value % 10 === 1 ? 0 : value % 10 >= 2 && value % 10 <= 4 ? 1 : 2];
}
function currentInput() {
  return {text: editor.value, domain: $('domain').value, filename: $('filename').textContent};
}
function setFilename(name) {
  $('filename').textContent = name;
  $('filename').title = name;
}
function setConnection(online) {
  $('connection').textContent = online ? 'Сервер доступен' : 'Сервер недоступен';
  $('connection-dot').classList.toggle('online', online);
  $('connection-dot').classList.toggle('offline', !online);
}
function updateState() {
  stale = !!report && (editor.value !== snapshot.text || $('domain').value !== snapshot.domain || $('filename').textContent !== snapshot.filename);
  $('export').disabled = !report || stale || busy;
  $('export').title = stale ? 'Повторите проверку после изменения конфигурации' : report ? 'Скачать текущий отчёт' : 'Сначала выполните проверку';
  $('analyze').disabled = busy;
  $('analyze-label').textContent = busy ? 'Проверяем конфигурацию…' : 'Проверить конфигурацию';
  $('reanalyze').disabled = busy;
  $('clear').disabled = !editor.value;
  $('results-panel').setAttribute('aria-busy', String(busy));
  $('stale-note').hidden = !stale;
  $('analysis-dot').classList.toggle('online', !!report && !stale && !busy && $('error').hidden);
  $('analysis-status').textContent = busy ? 'Выполняется проверка…' : !$('error').hidden ? 'Проверка требует внимания' : stale ? 'Нужна повторная проверка' : report ? 'Проверка завершена' : 'Готово к работе';
  $('result-state').textContent = busy ? 'ПРОВЕРКА…' : stale ? 'УСТАРЕЛО' : report ? 'ГОТОВО' : 'ОЖИДАНИЕ';
  $('result-state').className = 'result-state' + (busy ? ' loading' : stale ? ' outdated' : report ? ' complete' : '');
  if (report) $('metric-note').textContent = stale ? 'Предыдущий результат' : 'Последняя проверка';
  for (const button of document.querySelectorAll('.line-link')) button.disabled = stale || busy;
}
function showError(message) {
  $('error').textContent = message;
  $('error').hidden = !message;
  updateState();
}
function renderGutter() {
  // Render only the visible numbers, including for near-limit files.
  const lineHeight = parseFloat(getComputedStyle(editor).lineHeight);
  const padding = parseFloat(getComputedStyle(editor).paddingTop);
  const first = Math.max(0, Math.floor((editor.scrollTop - padding) / lineHeight));
  const visible = Math.ceil(editor.clientHeight / lineHeight) + 2;
  const count = editor.value ? lineCount : editor.placeholder.split('\n').length;
  const fragment = document.createDocumentFragment();
  for (let index = first; index < Math.min(count, first + visible); index++) {
    const number = node('span', index + 1 === activeLine ? 'current' : '', index + 1);
    number.style.top = (padding + index * lineHeight - editor.scrollTop) + 'px';
    fragment.append(number);
  }
  $('line-numbers').style.width = Math.max(42, String(Math.max(count, 1)).length * 8 + 18) + 'px';
  $('line-numbers').replaceChildren(fragment);
}
function updateCursor() {
  const before = editor.value.slice(0, editor.selectionStart);
  activeLine = before.split('\n').length;
  $('cursor-position').textContent = 'Стр. ' + activeLine + ', стлб. ' + (before.length - before.lastIndexOf('\n'));
  renderGutter();
}
function updateEditor() {
  lineCount = editor.value ? editor.value.split('\n').length : 0;
  $('line-count').textContent = lineCount + ' ' + plural(lineCount, ['строка', 'строки', 'строк']);
  const count = catalog.filter((rule) => rule.domain === $('domain').value).length;
  $('domain-rules').textContent = catalog.length ? count + ' ' + plural(count, ['правило', 'правила', 'правил']) : 'Правила не загружены';
  updateCursor();
  updateState();
}
function onEditorInput() {
  fileReadVersion++;
  undoSnapshot = null;
  $('undo-note').hidden = true;
  showError('');
  updateEditor();
}
function replaceEditor(value, filename, message) {
  const previous = currentInput();
  if (previous.text && (previous.text !== value || previous.filename !== filename)) {
    undoSnapshot = previous;
    $('undo-message').textContent = message;
    $('undo-note').hidden = false;
  } else {
    undoSnapshot = null;
    $('undo-note').hidden = true;
  }
  fileReadVersion++;
  editor.value = value;
  setFilename(filename);
  editor.scrollTop = 0;
  editor.scrollLeft = 0;
  editor.setSelectionRange(0, 0);
  showError('');
  updateEditor();
}
function loadSample() {
  replaceEditor(samples[$('domain').value], filenames[$('domain').value], 'В редактор загружен пример.');
  editor.focus();
}
function setFilter(value) {
  filter = value;
  for (const button of document.querySelectorAll('[data-filter]')) {
    button.classList.toggle('selected', button.dataset.filter === value);
    button.setAttribute('aria-pressed', String(button.dataset.filter === value));
  }
}
function empty(title, description, success = false) {
  const box = node('div', 'empty-state' + (success ? ' success' : ''));
  const symbol = node('div', 'empty-symbol', success ? '✓' : '⌕');
  symbol.setAttribute('aria-hidden', 'true');
  box.append(symbol, node('h3', '', title), node('p', '', description));
  return box;
}
function jumpToLine(lineNumber) {
  if (stale || busy) return;
  const parts = editor.value.split('\n');
  const index = Math.max(0, Math.min(parts.length - 1, lineNumber - 1));
  const start = parts.slice(0, index).reduce((total, part) => total + part.length + 1, 0);
  editor.focus();
  editor.setSelectionRange(start, start + parts[index].length);
  const lineHeight = parseFloat(getComputedStyle(editor).lineHeight);
  editor.scrollTop = Math.max(0, index * lineHeight - editor.clientHeight / 2 + lineHeight);
  editor.scrollLeft = 0;
  editor.scrollIntoView({block: 'nearest', behavior: 'smooth'});
  updateCursor();
}
function render() {
  if (!report) return;
  const results = $('results');
  const opened = new Set(Array.from(results.querySelectorAll('details[open]'), (details) => details.dataset.finding));
  results.replaceChildren();
  const query = $('search').value.trim().toLowerCase();
  const findings = report.findings.filter((finding) => {
    const meta = localized[finding.id] || {};
    return (filter === 'all' || finding.severity === filter) &&
      [meta.title, meta.description, meta.remediation, finding.id, finding.evidence, finding.remediation, finding.lines.join(' ')].join(' ').toLowerCase().includes(query);
  });
  const firstLine = (finding) => finding.lines[0] || 0;
  const severityRank = {high: 0, medium: 1, low: 2};
  findings.sort((a, b) => ($('sort').value === 'line' ? 0 : (severityRank[a.severity] ?? 3) - (severityRank[b.severity] ?? 3)) || firstLine(a) - firstLine(b) || a.id.localeCompare(b.id));
  $('results-summary').hidden = false;
  $('visible-count').textContent = 'Показано ' + findings.length + ' из ' + report.findings_count;
  if (!findings.length) {
    const box = report.findings.length
      ? empty('По этому запросу ничего нет', 'Измените запрос или сбросьте фильтры, чтобы увидеть все находки.')
      : empty('Правила не выявили находок', 'Проверка завершена. Изучите охват правил и учитывайте контекст вашей системы.', true);
    if (report.findings.length) {
      const reset = node('button', 'button secondary', 'Сбросить фильтры');
      reset.type = 'button';
      reset.addEventListener('click', () => {
        $('search').value = '';
        setFilter('all');
        render();
      });
      box.append(reset);
    }
    results.append(box);
    return;
  }
  for (const finding of findings) {
    const meta = localized[finding.id] || {};
    const card = node('article', 'finding risk-' + finding.severity);
    const top = node('div', 'finding-top');
    top.append(node('h3', '', meta.title || finding.id), node('span', 'badge risk-' + finding.severity, severityLabels[finding.severity] || finding.severity));
    card.append(top, node('p', 'rule-id', finding.id), node('p', '', meta.description || catalog.find((rule) => rule.id === finding.id)?.description || ''), node('p', 'evidence', finding.evidence));
    const line = node('button', 'line-link', '↗ ' + plural(finding.lines.length, ['Строка', 'Строки', 'Строки']) + ' ' + finding.lines.join(', '));
    line.type = 'button';
    line.disabled = stale || busy;
    line.addEventListener('click', () => jumpToLine(finding.lines[0]));
    card.append(line);
    const details = node('details');
    details.dataset.finding = finding.id + ':' + finding.lines.join(',');
    details.open = opened.has(details.dataset.finding);
    details.append(node('summary', '', 'Рекомендация по исправлению'), node('p', '', meta.remediation || finding.remediation));
    card.append(details);
    results.append(card);
  }
}
function renderCatalog() {
  const rules = catalog.filter((rule) => catalogFilter === 'all' || rule.domain === catalogFilter);
  $('catalog-count').textContent = rules.length + ' ' + plural(rules.length, ['правило', 'правила', 'правил']);
  $('rules').replaceChildren();
  for (const rule of rules) {
    const meta = localized[rule.id] || {};
    const card = node('details', 'rule');
    const summary = node('summary');
    const icon = node('span', 'rule-icon ' + rule.domain, {docker: 'D', nginx: 'N', linux: '>_'}[rule.domain] || '{}');
    icon.setAttribute('aria-hidden', 'true');
    const content = node('span', 'rule-content');
    content.append(node('span', 'rule-title', meta.title || rule.description), node('span', 'rule-id', rule.id));
    const chevron = node('span', 'rule-chevron', '›');
    chevron.setAttribute('aria-hidden', 'true');
    summary.append(icon, content, node('span', 'rule-domain', domains[rule.domain] || rule.domain), node('span', 'badge risk-' + rule.severity, severityLabels[rule.severity] || rule.severity), chevron);
    const details = node('div', 'rule-details');
    for (const [label, text] of [['Что проверяется. ', meta.description || rule.description], ['Рекомендация. ', meta.remediation || rule.remediation]]) {
      const paragraph = node('p');
      paragraph.append(node('strong', '', label), document.createTextNode(text));
      details.append(paragraph);
    }
    card.append(summary, details);
    $('rules').append(card);
  }
}
$('analysis-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy) return;
  const payload = currentInput();
  if (!payload.text.trim()) {
    showError('Добавьте конфигурацию в редактор перед проверкой.');
    return;
  }
  if (new TextEncoder().encode(payload.text).length > MAX_BYTES) {
    showError('Конфигурация превышает 1 МБ. Выберите файл меньшего размера.');
    return;
  }
  busy = true;
  showError('');
  const started = performance.now();
  try {
    const response = await fetch('/api/analyze', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload), signal: AbortSignal.timeout(20000)});
    let data;
    try { data = await response.json(); } catch { throw new Error('Сервер вернул некорректный ответ. Повторите проверку.'); }
    setConnection(true);
    if (!response.ok) throw new Error(data.error || 'Не удалось выполнить проверку.');
    report = data;
    snapshot = payload;
    $('total').textContent = report.findings_count;
    const high = report.findings.filter((f) => f.severity === 'high').length;
    const medium = report.findings.filter((f) => f.severity === 'medium').length;
    $('high').textContent = high;
    $('medium').textContent = medium;
    $('enabled').textContent = report.enabled_rules.length;
    $('domain-note').textContent = domains[report.domain];
    $('results-count').textContent = report.findings_count;
    $('filter-all').textContent = report.findings_count;
    $('filter-high').textContent = high;
    $('filter-medium').textContent = medium;
    $('result-subtitle').textContent = report.file + ' · ' + new Date().toLocaleTimeString('ru-RU', {hour: '2-digit', minute: '2-digit'}) + ' · ' + Math.max(1, Math.round(performance.now() - started)) + ' мс';
    $('result-subtitle').title = report.file;
    $('search').value = '';
    setFilter('all');
    updateState();
    render();
    $('results').scrollTop = 0;
  } catch (error) {
    if (error instanceof TypeError) setConnection(false);
    showError(error.name === 'TimeoutError' ? 'Проверка заняла слишком много времени. Попробуйте ещё раз.' : error instanceof TypeError ? 'Нет связи с сервером. Проверьте, запущена ли панель.' : error.message);
  } finally {
    busy = false;
    updateState();
  }
});
editor.addEventListener('input', onEditorInput);
for (const event of ['click', 'keyup', 'select']) editor.addEventListener(event, updateCursor);
editor.addEventListener('scroll', renderGutter);
new ResizeObserver(renderGutter).observe(editor);
$('analysis-form').addEventListener('keydown', (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
    event.preventDefault();
    $('analysis-form').requestSubmit();
  }
});
$('domain').addEventListener('change', () => {
  fileReadVersion++;
  setFilename(filenames[$('domain').value]);
  undoSnapshot = null;
  $('undo-note').hidden = true;
  showError('');
  updateEditor();
});
$('sample').addEventListener('click', loadSample);
$('empty-sample').addEventListener('click', loadSample);
$('reanalyze').addEventListener('click', () => $('analysis-form').requestSubmit());
$('clear').addEventListener('click', () => {
  replaceEditor('', filenames[$('domain').value], 'Редактор очищен.');
  editor.focus();
});
$('undo').addEventListener('click', () => {
  if (!undoSnapshot) return;
  const previous = undoSnapshot;
  undoSnapshot = null;
  fileReadVersion++;
  $('undo-note').hidden = true;
  editor.value = previous.text;
  $('domain').value = previous.domain;
  setFilename(previous.filename);
  showError('');
  updateEditor();
  editor.focus();
});
$('expand-editor').addEventListener('click', () => {
  const expanded = $('work-grid').classList.toggle('editor-wide');
  $('expand-editor').setAttribute('aria-pressed', String(expanded));
  const label = expanded ? 'Свернуть редактор' : 'Расширить редактор';
  $('expand-editor').setAttribute('aria-label', label);
  $('expand-editor').title = label;
});
async function readFile(file) {
  const version = ++fileReadVersion;
  try {
    if (file.size > MAX_BYTES) throw new Error('Размер файла превышает 1 МБ.');
    if (file.name.length > 255) throw new Error('Имя файла слишком длинное.');
    const text = new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer());
    if (version !== fileReadVersion) return;
    if (text.includes('\0')) throw new Error('Выберите текстовый файл конфигурации в UTF-8.');
    if (!text.trim()) throw new Error('Файл пуст. Выберите файл с конфигурацией.');
    replaceEditor(text, file.name, 'Открыт новый файл.');
    editor.focus();
  } catch (error) {
    if (version === fileReadVersion) showError(error instanceof TypeError ? 'Файл должен быть в кодировке UTF-8.' : error.message);
  }
}
$('upload').addEventListener('click', () => $('file-input').click());
$('file-input').addEventListener('change', () => {
  const file = $('file-input').files[0];
  $('file-input').value = '';
  if (file) readFile(file);
});
for (const event of ['dragenter', 'dragover']) {
  $('drop-zone').addEventListener(event, (e) => {
    if (!Array.from(e.dataTransfer.types).includes('Files')) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
    $('drop-zone').classList.add('dragging');
  });
}
$('drop-zone').addEventListener('dragleave', (event) => {
  if (!$('drop-zone').contains(event.relatedTarget)) $('drop-zone').classList.remove('dragging');
});
$('drop-zone').addEventListener('drop', (event) => {
  event.preventDefault();
  $('drop-zone').classList.remove('dragging');
  if (event.dataTransfer.files.length !== 1) {
    showError('Перетащите один файл конфигурации.');
    return;
  }
  readFile(event.dataTransfer.files[0]);
});
for (const event of ['dragover', 'drop']) document.addEventListener(event, (e) => {
  if (Array.from(e.dataTransfer.types).includes('Files')) e.preventDefault();
  if (event === 'drop') $('drop-zone').classList.remove('dragging');
});
$('search').addEventListener('input', render);
$('sort').addEventListener('change', render);
for (const button of document.querySelectorAll('[data-filter]')) {
  button.addEventListener('click', () => { setFilter(button.dataset.filter); render(); });
}
for (const button of document.querySelectorAll('[data-domain]')) {
  button.addEventListener('click', () => {
    catalogFilter = button.dataset.domain;
    for (const item of document.querySelectorAll('[data-domain]')) {
      item.classList.toggle('selected', item === button);
      item.setAttribute('aria-pressed', String(item === button));
    }
    if (catalog.length) renderCatalog();
  });
}
function updateNavigation() {
  const inCatalog = location.hash === '#catalog';
  for (const link of document.querySelectorAll('.nav-item')) {
    const active = link.getAttribute('href') === (inCatalog ? '#catalog' : '#workspace');
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  $('breadcrumb-current').textContent = inCatalog ? 'Каталог правил' : 'Анализ';
}
window.addEventListener('hashchange', updateNavigation);
$('export').addEventListener('click', () => {
  if (!report || stale || busy) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: 'application/json'}));
  const link = node('a');
  link.href = url;
  link.download = 'config-audit-report.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
async function initialize() {
  if (initialization) return initialization;
  initialization = (async () => {
    try {
      const responses = await Promise.all([fetch('/api/health', {signal: AbortSignal.timeout(10000)}), fetch('/api/rules', {signal: AbortSignal.timeout(10000)})]);
      if (responses.some((response) => !response.ok)) throw new Error('Unavailable');
      const [health, data] = await Promise.all(responses.map((response) => response.json()));
      if (health.status !== 'ok') throw new Error('Unavailable');
      catalog = data.rules;
      setConnection(true);
      $('rule-count').textContent = data.rules_count;
      $('rules-version').textContent = 'RULESET ' + data.ruleset_version;
      renderCatalog();
      updateEditor();
      showError('');
    } catch {
      setConnection(false);
      const message = node('p', 'catalog-message muted', 'Не удалось загрузить правила.');
      const retry = node('button', 'text-button', 'Повторить');
      retry.type = 'button';
      retry.addEventListener('click', initialize);
      message.append(retry);
      $('rules').replaceChildren(message);
      showError('Нет связи с сервером. Проверьте, запущена ли панель, и повторите загрузку правил.');
    }
  })();
  try { await initialization; } finally { initialization = null; }
}
updateEditor();
updateNavigation();
initialize();
