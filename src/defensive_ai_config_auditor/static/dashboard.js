'use strict';
const $ = (id) => document.getElementById(id);
const samples = {
  docker: 'services:\n  app:\n    image: nginx:alpine\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n',
  nginx: 'server {\n    listen 443 ssl;\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n    location / {\n        autoindex on;\n    }\n}\n',
  linux: '# SSH server configuration\nPermitRootLogin yes\nPasswordAuthentication yes\n'
};
const filenames = {docker: 'compose.yaml', nginx: 'nginx.conf', linux: 'sshd_config'};
const domains = {docker: 'Docker Compose', nginx: 'Nginx', linux: 'Linux · SSH'};
const titles = {
  'privileged-container': 'Контейнер с расширенными привилегиями',
  'writable-docker-socket': 'Доступ к Docker socket на запись',
  'root-user-default': 'Запуск от root или без явного пользователя',
  'writable-root-filesystem': 'Корневая файловая система доступна на запись',
  'legacy-tls-protocols': 'Включены устаревшие версии TLS',
  'directory-listing-enabled': 'Включён просмотр содержимого каталогов',
  'root-password-ssh-login': 'Разрешён вход root по паролю'
};
let report = null;
let catalog = [];
let filter = 'all';
let snapshot = null;
let busy = false;
let stale = false;
let fileReadVersion = 0;

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}
function showError(message) {
  $('error').textContent = message;
  $('error').hidden = !message;
}
function updateEditor() {
  const text = $('configuration').value;
  $('line-count').textContent = `${text ? text.split('\n').length : 0} строк`;
  if (report) {
    stale = text !== snapshot.text || $('domain').value !== snapshot.domain || $('filename').textContent !== snapshot.filename;
    $('export').disabled = stale || busy;
    render();
  }
}
function loadSample() {
  fileReadVersion++;
  $('configuration').value = samples[$('domain').value];
  $('filename').textContent = filenames[$('domain').value];
  showError('');
  updateEditor();
  $('configuration').focus();
}
function empty(title, description) {
  const box = node('div', 'empty-state');
  box.append(node('div', 'empty-symbol', '✓'), node('h3', '', title), node('p', '', description));
  return box;
}
function render() {
  if (!report) return;
  const results = $('results');
  results.replaceChildren();
  if (stale) results.append(node('p', 'stale-note', 'Конфигурация изменена. Запустите проверку заново — ниже предыдущий результат.'));
  const query = $('search').value.trim().toLowerCase();
  const findings = report.findings.filter((finding) =>
    (filter === 'all' || finding.severity === filter) &&
    [titles[finding.id], finding.id, finding.evidence, finding.remediation].join(' ').toLowerCase().includes(query));
  if (!findings.length) {
    results.append(report.findings.length ? empty('Ничего не найдено по фильтру', 'Измените уровень риска или поисковый запрос.') : empty('Правила не выявили находок', 'Проверка завершена. Учитывайте ограниченный охват правил.'));
    return;
  }
  for (const finding of findings) {
    const card = node('article', `finding risk-${finding.severity}`);
    const top = node('div', 'finding-top');
    top.append(node('h3', '', titles[finding.id] || finding.id), node('span', `badge risk-${finding.severity}`, finding.severity === 'high' ? 'Высокий риск' : 'Средний риск'));
    card.append(top, node('p', 'rule-id', finding.id), node('p', '', finding.evidence));
    const line = node('button', 'line-link', `Строки: ${finding.lines.join(', ')}`);
    line.type = 'button';
    line.disabled = stale;
    line.addEventListener('click', () => {
      const parts = $('configuration').value.split('\n');
      const index = Math.max(0, finding.lines[0] - 1);
      const start = parts.slice(0, index).reduce((total, part) => total + part.length + 1, 0);
      $('configuration').focus();
      $('configuration').setSelectionRange(start, start + (parts[index] || '').length);
    });
    card.append(line);
    const details = node('details');
    details.append(node('summary', '', 'Рекомендация по исправлению'), node('p', '', finding.remediation));
    card.append(details);
    results.append(card);
  }
}
$('analysis-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy) return;
  const payload = {text: $('configuration').value, domain: $('domain').value, filename: $('filename').textContent};
  if (new TextEncoder().encode(payload.text).length > 1000000) {
    showError('Конфигурация превышает 1 МБ. Выберите файл меньшего размера.');
    return;
  }
  busy = true;
  showError('');
  $('analyze').disabled = true;
  $('analyze').textContent = 'Проверяем конфигурацию…';
  $('export').disabled = true;
  document.querySelector('.results-panel').setAttribute('aria-busy', 'true');
  try {
    const response = await fetch('/api/analyze', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload), signal: AbortSignal.timeout(20000)});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Не удалось выполнить проверку.');
    report = data;
    snapshot = payload;
    $('total').textContent = report.findings_count;
    $('high').textContent = report.findings.filter((f) => f.severity === 'high').length;
    $('medium').textContent = report.findings.filter((f) => f.severity === 'medium').length;
    $('enabled').textContent = report.enabled_rules.length;
    $('domain-note').textContent = domains[report.domain];
    $('metric-note').textContent = 'Последняя завершённая проверка';
    $('results-count').textContent = report.findings_count;
    $('result-subtitle').textContent = `${report.file} · ${new Date().toLocaleTimeString('ru-RU', {hour: '2-digit', minute: '2-digit'})}`;
  } catch (error) {
    showError(error.name === 'TimeoutError' ? 'Проверка заняла слишком много времени. Попробуйте ещё раз.' : error.message === 'Failed to fetch' ? 'Нет связи с сервером. Проверьте, запущена ли панель.' : error.message);
  } finally {
    busy = false;
    $('analyze').disabled = false;
    $('analyze').textContent = 'Проверить конфигурацию →';
    document.querySelector('.results-panel').setAttribute('aria-busy', 'false');
    updateEditor();
  }
});
$('configuration').addEventListener('input', updateEditor);
$('domain').addEventListener('change', () => {
  fileReadVersion++;
  $('filename').textContent = filenames[$('domain').value];
  showError('');
  updateEditor();
});
$('sample').addEventListener('click', loadSample);
$('empty-sample').addEventListener('click', loadSample);
$('upload').addEventListener('click', () => $('file-input').click());
$('file-input').addEventListener('change', async () => {
  const file = $('file-input').files[0];
  if (!file) return;
  const version = ++fileReadVersion;
  try {
    if (file.size > 1000000) throw new Error('Размер файла превышает 1 МБ.');
    if (file.name.length > 255) throw new Error('Имя файла слишком длинное.');
    const text = new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer());
    if (version !== fileReadVersion) return;
    $('configuration').value = text;
    $('filename').textContent = file.name;
    showError('');
    updateEditor();
  } catch (error) {
    showError(error instanceof TypeError ? 'Файл должен быть в кодировке UTF-8.' : error.message);
  } finally {
    $('file-input').value = '';
  }
});
$('search').addEventListener('input', render);
for (const button of document.querySelectorAll('[data-filter]')) {
  button.addEventListener('click', () => {
    filter = button.dataset.filter;
    for (const item of document.querySelectorAll('[data-filter]')) {
      item.classList.toggle('selected', item === button);
      item.setAttribute('aria-pressed', String(item === button));
    }
    render();
  });
}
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
  try {
    const responses = await Promise.all([fetch('/api/health'), fetch('/api/rules')]);
    if (responses.some((response) => !response.ok)) throw new Error('Unavailable');
    const [health, data] = await Promise.all(responses.map((response) => response.json()));
    if (health.status !== 'ok') throw new Error('Unavailable');
    catalog = data.rules;
    $('connection').textContent = 'Сервер доступен';
    $('connection-dot').classList.add('online');
    $('rule-count').textContent = data.rules_count;
    $('rules-version').textContent = `RULESET ${data.ruleset_version}`;
    $('rules').replaceChildren();
    for (const rule of catalog) {
      const card = node('article', 'rule');
      const label = node('span', 'rule-domain');
      label.append(node('span', `severity-dot ${rule.severity}`), document.createTextNode(domains[rule.domain]));
      card.append(label, node('div', 'rule-id', rule.id), node('p', '', titles[rule.id] || rule.description));
      $('rules').append(card);
    }
  } catch {
    $('connection').textContent = 'Сервер недоступен';
    $('rules').replaceChildren(node('p', 'muted', 'Не удалось загрузить правила. Обновите страницу после запуска сервера.'));
    showError('Нет связи с сервером. Проверьте, запущена ли панель, и обновите страницу.');
  }
}
initialize();
