// kubeseal-webgui-go: zero-dependency ES module UI

const SCOPES = ['strict', 'namespace-wide', 'cluster-wide']
const SCOPE_DESCRIPTIONS = {
  strict: 'Secret must be sealed with the exact namespace and secret name.',
  'namespace-wide': 'Secret can be renamed, but only unsealed in the same namespace.',
  'cluster-wide': 'Secret can be unsealed in any namespace with any name.'
}
const FAVORITES_KEY = 'kubeseal-webgui:favorite-namespaces'
const THEME_KEY = 'kubeseal-webgui:theme'
const PARALLEL_SEAL_LIMIT = 4

const DNS_LABEL_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/
const DNS_SUBDOMAIN_RE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/
const SECRET_KEY_RE = /^[A-Za-z0-9_.-]+$/

const state = {
  config: {
    api_url: '',
    display_name: '',
    enable_existing_sealed_secret_loading: false,
    default_scope: 'strict',
    enable_namespace_listing: true,
    multiple_clusters: false,
    max_file_size_bytes: 1024 * 1024,
    app_version: 'dev',
    engine: 'native-go'
  },
  clusters: [],
  selectedCluster: '',
  namespaces: [],
  favoriteNamespaces: loadFavorites(),
  scope: 'strict',
  scopePickedByUser: false,
  namespaceName: '',
  namespaceTouched: false,
  newNamespace: false,
  additionalNamespaces: [],
  secretName: '',
  secretNameTouched: false,
  entries: [],
  nextEntryId: 1,
  sealing: false,
  blockingError: '',
  results: null,
  lastSubmission: null,
  existingSealedSecrets: [],
  pendingOverwriteAction: null,
  listboxOpen: false,
  listboxActiveIndex: -1,
  dragDepth: 0
}

// ---------- DOM Elements ----------

const el = {
  toastRegion: document.getElementById('toast-region'),
  displayNameBadge: document.getElementById('display-name-badge'),
  certPill: document.getElementById('cert-pill'),
  certPillLabel: document.getElementById('cert-pill-label'),
  themeToggle: document.getElementById('theme-toggle'),
  themeIcon: document.getElementById('theme-icon'),
  blockingBanner: document.getElementById('blocking-banner'),
  formView: document.getElementById('form-view'),
  resultsView: document.getElementById('results-view'),
  sealForm: document.getElementById('seal-form'),
  clusterSection: document.getElementById('cluster-section'),
  clusterSelect: document.getElementById('cluster-select'),
  clusterInClusterTag: document.getElementById('cluster-incluster-tag'),
  clusterMeta: document.getElementById('cluster-meta'),
  scopeGroup: document.getElementById('scope-group'),
  scopeDescription: document.getElementById('scope-description'),
  namespaceLabel: document.getElementById('namespace-label'),
  namespaceInput: document.getElementById('namespace-input'),
  namespaceClearBtn: document.getElementById('namespace-clear-btn'),
  namespaceListbox: document.getElementById('namespace-listbox'),
  namespaceError: document.getElementById('namespace-error'),
  newNamespaceWrap: document.getElementById('new-namespace-wrap'),
  newNamespaceCheckbox: document.getElementById('new-namespace-checkbox'),
  additionalNsWrap: document.getElementById('additional-ns-wrap'),
  additionalNsChips: document.getElementById('additional-ns-chips'),
  additionalNsInput: document.getElementById('additional-ns-input'),
  additionalNsDatalist: document.getElementById('additional-ns-datalist'),
  additionalNsError: document.getElementById('additional-ns-error'),
  secretNameLabel: document.getElementById('secret-name-label'),
  secretNameInput: document.getElementById('secret-name-input'),
  secretNameClearBtn: document.getElementById('secret-name-clear-btn'),
  secretNameHint: document.getElementById('secret-name-hint'),
  secretNameError: document.getElementById('secret-name-error'),
  secretNameSuggestion: document.getElementById('secret-name-suggestion'),
  pairsPanel: document.getElementById('pairs-panel'),
  dropOverlay: document.getElementById('drop-overlay'),
  pairsCount: document.getElementById('pairs-count'),
  pairsList: document.getElementById('pairs-list'),
  addPairBtn: document.getElementById('add-pair-btn'),
  removeAllBtn: document.getElementById('remove-all-btn'),
  importDotenvBtn: document.getElementById('import-dotenv-btn'),
  importExistingBtn: document.getElementById('import-existing-btn'),
  statusDot: document.getElementById('status-dot'),
  statusText: document.getElementById('status-text'),
  shortcutHint: document.getElementById('shortcut-hint'),
  encryptBtn: document.getElementById('encrypt-btn'),
  encryptBtnLabel: document.getElementById('encrypt-btn-label'),
  resultsContainer: document.getElementById('results-container'),
  editSecretsBtn: document.getElementById('edit-secrets-btn'),
  clearResultsBtn: document.getElementById('clear-results-btn'),
  footerVersion: document.getElementById('footer-version'),
  dotenvDialog: document.getElementById('dotenv-dialog'),
  dotenvTextarea: document.getElementById('dotenv-textarea'),
  dotenvFileInput: document.getElementById('dotenv-file-input'),
  dotenvPickFileBtn: document.getElementById('dotenv-pick-file-btn'),
  dotenvPreviewCount: document.getElementById('dotenv-preview-count'),
  dotenvApplyBtn: document.getElementById('dotenv-apply-btn'),
  existingDialog: document.getElementById('existing-dialog'),
  existingNsLabel: document.getElementById('existing-ns-label'),
  existingSearchInput: document.getElementById('existing-search-input'),
  existingList: document.getElementById('existing-list'),
  confirmDialog: document.getElementById('confirm-dialog'),
  confirmCancelBtn: document.getElementById('confirm-cancel-btn'),
  confirmOkBtn: document.getElementById('confirm-ok-btn')
}

// ---------- Validation & Helpers ----------

function isDnsLabel(v) {
  return typeof v === 'string' && v.length <= 63 && DNS_LABEL_RE.test(v)
}

function isDnsSubdomain(v) {
  return typeof v === 'string' && v.length <= 253 && DNS_SUBDOMAIN_RE.test(v)
}

function isValidSecretKey(v) {
  return typeof v === 'string' && v.length > 0 && v.length <= 253 && v !== '.' && v !== '..' && SECRET_KEY_RE.test(v)
}

function toDnsSubdomain(text) {
  if (typeof text !== 'string') return ''
  const clean = (s) => s.split('.').map((p) => p.replace(/^-+|-+$/g, '')).filter(Boolean).join('.')
  const normalized = text
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9.]+/g, '-')
  return clean(clean(normalized).slice(0, 253))
}

function scopeNeedsNamespace(scope) {
  return scope !== 'cluster-wide'
}

function scopeNeedsName(scope) {
  return scope === 'strict'
}

function joinApiUrl(path) {
  const base = (state.config.api_url || '').replace(/\/+$/, '')
  return base ? `${base}/${path}` : path
}

async function requestJson(url, options = {}) {
  const resp = await fetch(url, options)
  const reqId = resp.headers.get('X-Request-ID') || ''
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`
    try {
      const body = await resp.json()
      if (body && body.detail) detail = body.detail
    } catch {
      // ignore parse failure
    }
    const suffix = reqId ? ` (request id: ${reqId})` : ''
    throw new Error(`${detail}${suffix}`)
  }
  return resp.json()
}

function bytesToBase64(bytes) {
  let binary = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

function utf8ToBase64(str) {
  return bytesToBase64(new TextEncoder().encode(str))
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / (1024 * 1024)).toFixed(2)} MB`
}

function shortFingerprint(fp) {
  if (!fp) return ''
  const parts = fp.split(':')
  if (parts.length <= 8) return fp
  return `${parts.slice(0, 4).join(':')}…${parts.slice(-4).join(':')}`
}

// ---------- Dotenv Parsing ----------

const DOTENV_ASSIGN_RE = /^(?:export\s+)?([A-Za-z0-9_.-]+)\s*=(.*)$/
const DOTENV_ESCAPES = { n: '\n', r: '\r', t: '\t', '"': '"', '\\': '\\' }

function parseDotenvValue(raw) {
  const text = raw.trimStart()
  const quote = text[0]
  if (quote !== '"' && quote !== "'") {
    if (text.length < raw.length && text.startsWith('#')) return ''
    return text.replace(/\s#.*$/, '').trim()
  }
  let out = ''
  for (let i = 1; i < text.length; i++) {
    const ch = text[i]
    if (ch === quote) {
      const rest = text.slice(i + 1).trim()
      return rest === '' || rest.startsWith('#') ? out : null
    }
    if (quote === '"' && ch === '\\' && i + 1 < text.length) {
      const nxt = text[++i]
      out += DOTENV_ESCAPES[nxt] ?? `\\${nxt}`
    } else {
      out += ch
    }
  }
  return null
}

function parseDotenvLine(line) {
  const trimmed = line.trim()
  if (!trimmed || trimmed.startsWith('#')) return null
  const m = DOTENV_ASSIGN_RE.exec(trimmed)
  if (!m) return null
  const value = parseDotenvValue(m[2])
  return value === null ? null : { key: m[1], value }
}

function parseDotenv(text) {
  return text.replace(/^\uFEFF/, '').split(/\r?\n/).map(parseDotenvLine).filter(Boolean)
}

function isDotenvFileName(name) {
  const lower = name.toLowerCase()
  return lower === '.env' || lower.endsWith('.env')
}

function looksLikeDotenv(text) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
  if (lines.length === 0) return false
  return lines.every((l) => {
    const p = parseDotenvLine(l)
    return p !== null && p.value !== '' && !p.value.startsWith('=')
  })
}

// ---------- Persistence ----------

function loadFavorites() {
  try {
    const raw = localStorage.getItem(FAVORITES_KEY)
    const arr = JSON.parse(raw || '[]')
    return new Set(Array.isArray(arr) ? arr.filter((x) => typeof x === 'string') : [])
  } catch {
    return new Set()
  }
}

function saveFavorites() {
  try {
    localStorage.setItem(FAVORITES_KEY, JSON.stringify([...state.favoriteNamespaces]))
  } catch {
    // ignore storage errors
  }
}

function initTheme() {
  let theme = null
  try {
    theme = localStorage.getItem(THEME_KEY)
  } catch {
    // ignore
  }
  if (!theme) {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  }
  applyTheme(theme)
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme)
  el.themeIcon.textContent = theme === 'dark' ? '☀' : '☾'
  try {
    localStorage.setItem(THEME_KEY, theme)
  } catch {
    // ignore
  }
}

// ---------- Toasts & Clipboard ----------

function showToast(message, kind = 'success', timeoutMs = 3500) {
  const node = document.createElement('div')
  node.className = `toast toast--${kind}`
  node.textContent = message
  el.toastRegion.appendChild(node)
  window.setTimeout(() => {
    node.remove()
  }, timeoutMs)
}

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text)
    showToast(successMsg, 'success')
  } catch {
    showToast('Failed to copy to clipboard.', 'error', 4500)
  }
}

function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: 'application/x-yaml;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

// ---------- Entries Management ----------

function createEntry({ key = '', value = '', file = null, mode = null, masked = false } = {}) {
  return {
    id: state.nextEntryId++,
    key,
    value,
    file,
    mode: mode || (file ? 'file' : 'text'),
    masked
  }
}

function isEntryBlank(entry) {
  return !entry.key && !entry.value && !entry.file
}

function isEntryComplete(entry) {
  if (!isValidSecretKey(entry.key)) return false
  if (entry.mode === 'file') {
    return entry.file !== null && entry.file.size <= state.config.max_file_size_bytes
  }
  return true
}

function getDuplicateKeys() {
  const counts = new Map()
  for (const e of state.entries) {
    if (!e.key) continue
    counts.set(e.key, (counts.get(e.key) || 0) + 1)
  }
  const dups = new Set()
  for (const [k, c] of counts.entries()) {
    if (c > 1) dups.add(k)
  }
  return dups
}

// ---------- Cluster / Namespace State ----------

function activeClusterObj() {
  if (!state.clusters.length) return null
  return state.clusters.find((c) => c.name === state.selectedCluster) || state.clusters[0]
}

function isInClusterActive() {
  const c = activeClusterObj()
  return c ? Boolean(c.inCluster) : true
}

function isNamespaceListingActive() {
  return Boolean(state.config.enable_namespace_listing) && isInClusterActive()
}

function isFreeTextNamespace() {
  return !isNamespaceListingActive() || state.newNamespace
}

function sortedNamespaces(filter = '') {
  const q = filter.trim().toLowerCase()
  const filtered = state.namespaces.filter((ns) => !q || ns.toLowerCase().includes(q))
  return filtered.sort((a, b) => {
    const af = state.favoriteNamespaces.has(a) ? 0 : 1
    const bf = state.favoriteNamespaces.has(b) ? 0 : 1
    if (af !== bf) return af - bf
    return a.localeCompare(b)
  })
}

function namespacesToSeal() {
  if (!scopeNeedsNamespace(state.scope)) return ['']
  const list = [state.namespaceName]
  for (const extra of state.additionalNamespaces) {
    if (extra && !list.includes(extra)) list.push(extra)
  }
  return list
}

// ---------- Rendering ----------

function renderClusterHeader() {
  const c = activeClusterObj()
  if (c && c.fingerprint) {
    el.certPill.classList.remove('hidden')
    const prefix = state.clusters.length > 1 ? `${c.name} · ` : ''
    el.certPillLabel.textContent = `${prefix}${shortFingerprint(c.fingerprint)}`
    const expiry = c.notAfter ? `\nValid until: ${new Date(c.notAfter).toLocaleDateString()}` : ''
    el.certPill.title = `Active certificate SHA-256:\n${c.fingerprint}${expiry}\nClick to copy fingerprint`
  } else {
    el.certPill.classList.add('hidden')
  }

  if (state.clusters.length > 1) {
    el.clusterSection.classList.remove('hidden')
    if (el.clusterSelect.options.length !== state.clusters.length) {
      el.clusterSelect.replaceChildren()
      for (const cl of state.clusters) {
        const opt = document.createElement('option')
        opt.value = cl.name
        opt.textContent = cl.name
        el.clusterSelect.appendChild(opt)
      }
    }
    el.clusterSelect.value = c ? c.name : ''
    el.clusterInClusterTag.classList.toggle('hidden', !c?.inCluster)
    if (c?.fingerprint) {
      const expiry = c.notAfter ? ` · expires ${c.notAfter.slice(0, 10)}` : ''
      el.clusterMeta.textContent = `SHA-256: ${c.fingerprint}${expiry}`
    } else {
      el.clusterMeta.textContent = ''
    }
  } else {
    el.clusterSection.classList.add('hidden')
  }
}

function renderScopeAndTarget() {
  for (const btn of el.scopeGroup.querySelectorAll('.segmented__btn')) {
    btn.setAttribute('aria-pressed', String(btn.dataset.scope === state.scope))
  }
  el.scopeDescription.textContent = SCOPE_DESCRIPTIONS[state.scope] || ''

  const nsNeeded = scopeNeedsNamespace(state.scope)
  const listingActive = isNamespaceListingActive()
  const freeText = isFreeTextNamespace()

  el.namespaceLabel.textContent = state.newNamespace && listingActive ? 'New namespace name' : 'Namespace name'
  el.namespaceInput.disabled = !nsNeeded
  el.namespaceInput.placeholder = !nsNeeded
    ? 'Not required for cluster-wide scope'
    : freeText
      ? 'e.g. production'
      : 'Select or filter namespace...'
  if (el.namespaceInput.value !== state.namespaceName) {
    el.namespaceInput.value = state.namespaceName
  }
  el.namespaceClearBtn.classList.toggle('hidden', !nsNeeded || !state.namespaceName)

  el.newNamespaceWrap.classList.toggle('hidden', !listingActive)
  el.newNamespaceCheckbox.disabled = !nsNeeded
  el.newNamespaceCheckbox.checked = state.newNamespace

  // Namespace validation
  let nsErr = ''
  if (nsNeeded && state.namespaceTouched) {
    if (!state.namespaceName) {
      nsErr = 'Namespace is required for this scope.'
    } else if (!isDnsLabel(state.namespaceName)) {
      nsErr = "Must be lowercase alphanumerics or '-', starting and ending alphanumeric (max 63 chars)."
    } else if (!freeText && state.namespaces.length > 0 && !state.namespaces.includes(state.namespaceName)) {
      nsErr = 'Namespace not found in cluster. Check "Namespace does not exist yet" to use a custom name.'
    }
  }
  el.namespaceInput.classList.toggle('is-invalid', Boolean(nsErr))
  el.namespaceError.textContent = nsErr
  el.namespaceError.classList.toggle('hidden', !nsErr)

  // Additional namespaces
  const showAdditional = nsNeeded && Boolean(state.namespaceName) && isDnsLabel(state.namespaceName)
  el.additionalNsWrap.classList.toggle('hidden', !showAdditional)
  renderAdditionalNamespaces()

  // Secret name
  const nameNeeded = scopeNeedsName(state.scope)
  el.secretNameLabel.textContent = nameNeeded ? 'Secret name' : 'Secret name (optional)'
  if (el.secretNameInput.value !== state.secretName) {
    el.secretNameInput.value = state.secretName
  }
  el.secretNameClearBtn.classList.toggle('hidden', !state.secretName)

  if (!nameNeeded) {
    el.secretNameHint.textContent = 'Not bound by encryption in this scope; only used in the generated YAML.'
    el.secretNameHint.classList.remove('hidden')
  } else {
    el.secretNameHint.classList.add('hidden')
  }

  let nameErr = ''
  let suggestion = ''
  if (state.secretNameTouched || state.secretName) {
    if (nameNeeded && !state.secretName) {
      nameErr = 'Secret name is required for strict scope.'
    } else if (state.secretName && !isDnsSubdomain(state.secretName)) {
      nameErr = "Must be a valid DNS subdomain (lowercase alphanumerics, '-', or '.')."
      const fixed = toDnsSubdomain(state.secretName)
      if (fixed && fixed !== state.secretName) suggestion = fixed
    }
  }
  el.secretNameInput.classList.toggle('is-invalid', Boolean(nameErr))
  el.secretNameError.textContent = nameErr
  el.secretNameError.classList.toggle('hidden', !nameErr)

  if (suggestion) {
    el.secretNameSuggestion.textContent = `Use "${suggestion}"`
    el.secretNameSuggestion.dataset.suggestion = suggestion
    el.secretNameSuggestion.classList.remove('hidden')
  } else {
    el.secretNameSuggestion.classList.add('hidden')
  }

  // Import existing SealedSecret button visibility
  const existingAvailable =
    Boolean(state.config.enable_existing_sealed_secret_loading) &&
    isInClusterActive() &&
    nsNeeded &&
    isDnsLabel(state.namespaceName) &&
    !state.newNamespace
  el.importExistingBtn.classList.toggle('hidden', !existingAvailable)
}

function renderAdditionalNamespaces() {
  el.additionalNsChips.replaceChildren()
  let firstInvalid = ''
  for (const ns of state.additionalNamespaces) {
    const valid = isDnsLabel(ns)
    if (!valid && !firstInvalid) firstInvalid = ns
    const chip = document.createElement('span')
    chip.className = valid ? 'chip' : 'chip chip--invalid'
    chip.append(document.createTextNode(ns))
    const rm = document.createElement('button')
    rm.type = 'button'
    rm.className = 'chip__remove'
    rm.setAttribute('aria-label', `Remove namespace ${ns}`)
    rm.textContent = '×'
    rm.addEventListener('click', () => {
      state.additionalNamespaces = state.additionalNamespaces.filter((n) => n !== ns)
      renderAll()
    })
    chip.appendChild(rm)
    el.additionalNsChips.appendChild(chip)
  }

  el.additionalNsDatalist.replaceChildren()
  if (!isFreeTextNamespace()) {
    for (const ns of sortedNamespaces()) {
      if (ns === state.namespaceName || state.additionalNamespaces.includes(ns)) continue
      const opt = document.createElement('option')
      opt.value = ns
      el.additionalNsDatalist.appendChild(opt)
    }
  }

  if (firstInvalid) {
    el.additionalNsError.textContent = `Invalid additional namespace "${firstInvalid}".`
    el.additionalNsError.classList.remove('hidden')
  } else {
    el.additionalNsError.classList.add('hidden')
  }
}

function renderNamespaceListbox() {
  if (!state.listboxOpen || isFreeTextNamespace() || !scopeNeedsNamespace(state.scope)) {
    el.namespaceListbox.classList.add('hidden')
    el.namespaceInput.setAttribute('aria-expanded', 'false')
    return
  }
  const items = sortedNamespaces(state.namespaceName)
  el.namespaceListbox.replaceChildren()
  if (items.length === 0) {
    const empty = document.createElement('div')
    empty.className = 'listbox__empty'
    empty.textContent = state.namespaces.length === 0 ? 'No namespaces available' : 'No matching namespaces'
    el.namespaceListbox.appendChild(empty)
  } else {
    items.forEach((ns, idx) => {
      const row = document.createElement('div')
      row.className = 'listbox__item'
      row.setAttribute('role', 'option')
      row.setAttribute('aria-selected', String(ns === state.namespaceName))
      if (ns === state.namespaceName) row.classList.add('is-selected')
      if (idx === state.listboxActiveIndex) row.classList.add('is-active')

      const favBtn = document.createElement('button')
      favBtn.type = 'button'
      const isFav = state.favoriteNamespaces.has(ns)
      favBtn.className = isFav ? 'listbox__fav is-fav' : 'listbox__fav'
      favBtn.textContent = isFav ? '★' : '☆'
      favBtn.setAttribute('aria-label', isFav ? `Remove ${ns} from favorites` : `Add ${ns} to favorites`)
      favBtn.addEventListener('mousedown', (e) => {
        e.preventDefault()
        e.stopPropagation()
        if (state.favoriteNamespaces.has(ns)) state.favoriteNamespaces.delete(ns)
        else state.favoriteNamespaces.add(ns)
        saveFavorites()
        renderNamespaceListbox()
      })

      const label = document.createElement('span')
      label.textContent = ns

      row.append(favBtn, label)
      row.addEventListener('mousedown', (e) => {
        e.preventDefault()
        state.namespaceName = ns
        state.namespaceTouched = true
        state.listboxOpen = false
        renderAll()
      })
      el.namespaceListbox.appendChild(row)
    })
  }
  el.namespaceListbox.classList.remove('hidden')
  el.namespaceInput.setAttribute('aria-expanded', 'true')
}

function renderPairs() {
  const dupKeys = getDuplicateKeys()
  el.pairsCount.textContent = String(state.entries.length)
  el.pairsList.replaceChildren()

  state.entries.forEach((entry, idx) => {
    const row = document.createElement('div')
    row.className = 'pair-row'
    row.dataset.entryId = String(entry.id)

    // Key column
    const keyCell = document.createElement('div')
    keyCell.className = 'pair-cell'
    const keyLabel = document.createElement('label')
    keyLabel.className = 'field-label field-label--sm'
    keyLabel.textContent = `Key #${idx + 1}`
    const keyId = `key-input-${entry.id}`
    keyLabel.setAttribute('for', keyId)

    const keyInput = document.createElement('input')
    keyInput.id = keyId
    keyInput.type = 'text'
    keyInput.className = 'input mono'
    keyInput.placeholder = 'e.g. DATABASE_URL'
    keyInput.autocomplete = 'off'
    keyInput.spellcheck = false
    keyInput.value = entry.key

    const keyErrEl = document.createElement('div')
    keyErrEl.className = 'field-error hidden'

    const updateKeyValidation = () => {
      const currentDups = getDuplicateKeys()
      let msg = ''
      if (entry.key && !isValidSecretKey(entry.key)) {
        msg = "Allowed characters: A-Z, a-z, 0-9, '-', '_', '.'"
      } else if (entry.key && currentDups.has(entry.key)) {
        msg = 'Duplicate key name.'
      }
      keyInput.classList.toggle('is-invalid', Boolean(msg))
      keyErrEl.textContent = msg
      keyErrEl.classList.toggle('hidden', !msg)
    }

    keyInput.addEventListener('input', (e) => {
      entry.key = e.target.value
      updateKeyValidation()
      refreshDuplicateHighlights()
      renderActionBar()
    })
    updateKeyValidation()

    keyCell.append(keyLabel, keyInput, keyErrEl)

    // Value / File column
    const valCell = document.createElement('div')
    valCell.className = 'pair-cell'

    const valBar = document.createElement('div')
    valBar.className = 'pair-value-bar'

    const modeTabs = document.createElement('div')
    modeTabs.className = 'pair-mode-tabs'

    const textTab = document.createElement('button')
    textTab.type = 'button'
    textTab.className = entry.mode === 'text' ? 'pair-mode-btn is-active' : 'pair-mode-btn'
    textTab.textContent = 'Text'
    textTab.addEventListener('click', () => {
      entry.mode = 'text'
      entry.file = null
      renderPairs()
      renderActionBar()
    })

    const fileTab = document.createElement('button')
    fileTab.type = 'button'
    fileTab.className = entry.mode === 'file' ? 'pair-mode-btn is-active' : 'pair-mode-btn'
    fileTab.textContent = 'File'
    fileTab.addEventListener('click', () => {
      entry.mode = 'file'
      renderPairs()
      renderActionBar()
    })

    modeTabs.append(textTab, fileTab)
    valBar.appendChild(modeTabs)

    if (entry.mode === 'text') {
      const maskBtn = document.createElement('button')
      maskBtn.type = 'button'
      maskBtn.className = 'btn btn--ghost btn--sm'
      maskBtn.textContent = entry.masked ? 'Show' : 'Hide'
      maskBtn.addEventListener('click', () => {
        entry.masked = !entry.masked
        renderPairs()
      })
      valBar.appendChild(maskBtn)

      const textarea = document.createElement('textarea')
      textarea.className = entry.masked ? 'input textarea pair-value-input pair-value-input--masked' : 'input textarea pair-value-input'
      textarea.rows = entry.value.includes('\n') ? Math.min(6, entry.value.split('\n').length + 1) : 1
      textarea.placeholder = 'Secret plaintext value (may be empty or multiline)'
      textarea.spellcheck = false
      textarea.value = entry.value
      textarea.addEventListener('input', (e) => {
        entry.value = e.target.value
        renderActionBar()
      })
      valCell.append(valBar, textarea)
    } else {
      const fileRow = document.createElement('div')
      fileRow.className = 'file-picker-row'

      const fileInput = document.createElement('input')
      fileInput.type = 'file'
      fileInput.className = 'file-hidden'
      fileInput.addEventListener('change', (e) => {
        const file = e.target.files?.[0] || null
        if (file && file.size > state.config.max_file_size_bytes) {
          showToast(`${file.name}: exceeds ${formatBytes(state.config.max_file_size_bytes)} limit.`, 'error', 4500)
          return
        }
        entry.file = file
        if (file && !entry.key) {
          entry.key = file.name
        }
        renderPairs()
        renderActionBar()
      })

      const pickBtn = document.createElement('button')
      pickBtn.type = 'button'
      pickBtn.className = 'btn btn--outline btn--sm'
      pickBtn.textContent = entry.file ? 'Change file' : 'Select file'
      pickBtn.addEventListener('click', () => fileInput.click())

      const fileInfo = document.createElement('span')
      fileInfo.className = 'file-info mono'
      fileInfo.textContent = entry.file
        ? `${entry.file.name} (${formatBytes(entry.file.size)})`
        : `No file selected (max ${formatBytes(state.config.max_file_size_bytes)})`

      fileRow.append(fileInput, pickBtn, fileInfo)
      valCell.append(valBar, fileRow)
    }

    // Remove button column
    const actionsCell = document.createElement('div')
    actionsCell.className = 'pair-actions'
    const rmBtn = document.createElement('button')
    rmBtn.type = 'button'
    rmBtn.className = 'icon-btn icon-btn--danger'
    rmBtn.title = 'Remove pair'
    rmBtn.setAttribute('aria-label', `Remove pair ${idx + 1}`)
    rmBtn.textContent = '×'
    rmBtn.addEventListener('click', () => {
      if (state.entries.length === 1) {
        state.entries = [createEntry()]
      } else {
        state.entries = state.entries.filter((e) => e.id !== entry.id)
      }
      renderPairs()
      renderActionBar()
    })
    actionsCell.appendChild(rmBtn)

    row.append(keyCell, valCell, actionsCell)
    el.pairsList.appendChild(row)
  })
}

function refreshDuplicateHighlights() {
  const dupKeys = getDuplicateKeys()
  for (const row of el.pairsList.querySelectorAll('.pair-row')) {
    const id = Number(row.dataset.entryId)
    const entry = state.entries.find((e) => e.id === id)
    if (!entry) continue
    const input = row.querySelector('input[type="text"]')
    const errEl = row.querySelector('.field-error')
    if (!input || !errEl) continue
    let msg = ''
    if (entry.key && !isValidSecretKey(entry.key)) {
      msg = "Allowed characters: A-Z, a-z, 0-9, '-', '_', '.'"
    } else if (entry.key && dupKeys.has(entry.key)) {
      msg = 'Duplicate key name.'
    }
    input.classList.toggle('is-invalid', Boolean(msg))
    errEl.textContent = msg
    errEl.classList.toggle('hidden', !msg)
  }
}

function isFormReady() {
  if (state.blockingError || state.sealing) return false
  if (scopeNeedsNamespace(state.scope)) {
    if (!isDnsLabel(state.namespaceName)) return false
    if (!isFreeTextNamespace() && state.namespaces.length > 0 && !state.namespaces.includes(state.namespaceName)) {
      return false
    }
    for (const extra of state.additionalNamespaces) {
      if (!isDnsLabel(extra)) return false
    }
  }
  if (scopeNeedsName(state.scope)) {
    if (!isDnsSubdomain(state.secretName)) return false
  } else if (state.secretName && !isDnsSubdomain(state.secretName)) {
    return false
  }
  if (state.entries.length === 0) return false
  if (getDuplicateKeys().size > 0) return false
  return state.entries.every(isEntryComplete)
}

function renderActionBar() {
  const ready = isFormReady()
  el.statusDot.classList.toggle('is-ready', ready)
  if (ready) {
    const nsList = namespacesToSeal()
    const parts = [
      `${state.entries.length} ${state.entries.length === 1 ? 'key' : 'keys'}`,
      state.scope
    ]
    if (scopeNeedsNamespace(state.scope)) {
      parts.push(nsList.length > 1 ? `${nsList.length} namespaces` : nsList[0])
    }
    if (state.clusters.length > 1 && state.selectedCluster) {
      parts.push(state.selectedCluster)
    }
    el.statusText.textContent = `Ready to seal · ${parts.join(' · ')}`
  } else if (state.blockingError) {
    el.statusText.textContent = state.blockingError
  } else {
    el.statusText.textContent = 'Complete required fields to encrypt'
  }
  el.encryptBtn.disabled = !ready
  el.encryptBtnLabel.textContent = state.sealing ? 'Sealing…' : 'Encrypt'
}

// ---------- YAML Manifest Rendering ----------

function renderSealedSecretYaml({ name, namespace, scope, entries }) {
  const lines = [
    'apiVersion: bitnami.com/v1alpha1',
    'kind: SealedSecret',
    'metadata:',
    `  name: ${name || '# no secret name given'}`,
    `  namespace: ${namespace || '# no namespace name given'}`
  ]
  if (scope !== 'strict') {
    lines.push(`  annotations: { sealedsecrets.bitnami.com/${scope}: "true" }`)
  }
  lines.push('spec:')
  lines.push('  encryptedData:')
  for (const item of entries) {
    lines.push(`    ${item.key}: ${item.value}`)
  }
  return lines.join('\n')
}

function renderEncryptedDataSnippet(entries) {
  return ['encryptedData:', ...entries.map((e) => `  ${e.key}: ${e.value}`)].join('\n')
}

function buildHighlightedYamlNode(yamlText) {
  const frag = document.createDocumentFragment()
  const lines = yamlText.split('\n')
  lines.forEach((line, idx) => {
    const colonIdx = line.indexOf(':')
    if (colonIdx !== -1) {
      const keyPart = line.slice(0, colonIdx + 1)
      const rest = line.slice(colonIdx + 1)
      const kSpan = document.createElement('span')
      kSpan.className = 'yaml-key'
      kSpan.textContent = keyPart
      frag.appendChild(kSpan)

      const trimmedRest = rest.trimStart()
      if (trimmedRest.startsWith('#')) {
        const cSpan = document.createElement('span')
        cSpan.className = 'yaml-comment'
        cSpan.textContent = rest
        frag.appendChild(cSpan)
      } else {
        const vSpan = document.createElement('span')
        vSpan.className = 'yaml-str'
        vSpan.textContent = rest
        frag.appendChild(vSpan)
      }
    } else {
      frag.appendChild(document.createTextNode(line))
    }
    if (idx < lines.length - 1) frag.appendChild(document.createTextNode('\n'))
  })
  return frag
}

function renderResults() {
  const showResults = Array.isArray(state.results) && state.results.length > 0
  el.formView.classList.toggle('hidden', showResults)
  el.resultsView.classList.toggle('hidden', !showResults)
  if (!showResults) return

  el.resultsContainer.replaceChildren()
  const sub = state.lastSubmission
  const multiNs = state.results.length > 1

  state.results.forEach((res) => {
    const manifest = renderSealedSecretYaml({
      name: sub.secretName,
      namespace: res.namespace,
      scope: sub.scope,
      entries: res.entries
    })

    // Manifest Card
    const card = document.createElement('div')
    card.className = 'panel'

    const header = document.createElement('div')
    header.className = 'panel__header panel__header--wrap'

    const titleWrap = document.createElement('div')
    titleWrap.className = 'panel__title-wrap'
    const h2 = document.createElement('h2')
    h2.className = 'panel__title'
    h2.textContent = multiNs ? `Generated Sealed Secret · ${res.namespace}` : 'Generated Sealed Secret'
    titleWrap.appendChild(h2)

    const actions = document.createElement('div')
    actions.className = 'panel__actions'

    const copyYamlBtn = document.createElement('button')
    copyYamlBtn.type = 'button'
    copyYamlBtn.className = 'btn btn--outline btn--sm'
    copyYamlBtn.textContent = 'Copy YAML'
    copyYamlBtn.addEventListener('click', () => copyText(manifest, 'SealedSecret YAML copied to clipboard!'))

    const dlBtn = document.createElement('button')
    dlBtn.type = 'button'
    dlBtn.className = 'btn btn--primary btn--sm'
    dlBtn.textContent = 'Download .yaml'
    dlBtn.addEventListener('click', () => {
      const base = sub.secretName || 'sealed-secret'
      const fileName = multiNs && res.namespace ? `${base}-${res.namespace}.yaml` : `${base}.yaml`
      downloadTextFile(fileName, manifest + '\n')
      showToast(`Downloaded ${fileName}`)
    })

    actions.append(copyYamlBtn, dlBtn)
    header.append(titleWrap, actions)

    // Summary chips
    const chips = document.createElement('div')
    chips.className = 'result-card__chips'
    const chipTexts = [`${res.entries.length} ${res.entries.length === 1 ? 'key' : 'keys'}`]
    if (sub.cluster) chipTexts.push(`cluster: ${sub.cluster}`)
    if (scopeNeedsNamespace(sub.scope) && res.namespace) chipTexts.push(`ns: ${res.namespace}`)
    chipTexts.push(`scope: ${sub.scope}`)
    for (const txt of chipTexts) {
      const sp = document.createElement('span')
      sp.className = 'summary-chip'
      sp.textContent = txt
      chips.appendChild(sp)
    }

    const pre = document.createElement('pre')
    pre.className = 'code-block'
    const code = document.createElement('code')
    code.appendChild(buildHighlightedYamlNode(manifest))
    pre.appendChild(code)

    card.append(header, chips, pre)

    // Sealed values individual copy card
    const keysCard = document.createElement('div')
    keysCard.className = 'panel'

    const keysHeader = document.createElement('div')
    keysHeader.className = 'panel__header panel__header--wrap'
    const keysTitleWrap = document.createElement('div')
    keysTitleWrap.className = 'panel__title-wrap'
    const kh2 = document.createElement('h3')
    kh2.className = 'panel__title'
    kh2.textContent = multiNs ? `Sealed values · ${res.namespace}` : 'Sealed values'
    const countBadge = document.createElement('span')
    countBadge.className = 'count-badge'
    countBadge.textContent = String(res.entries.length)
    keysTitleWrap.append(kh2, countBadge)

    const copySnippetBtn = document.createElement('button')
    copySnippetBtn.type = 'button'
    copySnippetBtn.className = 'btn btn--ghost btn--sm'
    copySnippetBtn.textContent = 'Copy encryptedData block'
    copySnippetBtn.addEventListener('click', () =>
      copyText(renderEncryptedDataSnippet(res.entries), 'Copied encryptedData YAML block!')
    )
    keysHeader.append(keysTitleWrap, copySnippetBtn)

    const list = document.createElement('div')
    list.className = 'sealed-keys-list'
    for (const item of res.entries) {
      const kRow = document.createElement('div')
      kRow.className = 'sealed-key-row'

      const meta = document.createElement('div')
      meta.className = 'sealed-key-row__meta'
      const kName = document.createElement('div')
      kName.className = 'sealed-key-row__name'
      kName.textContent = item.key
      const kVal = document.createElement('div')
      kVal.className = 'sealed-key-row__val'
      kVal.textContent = item.value
      meta.append(kName, kVal)

      const cBtn = document.createElement('button')
      cBtn.type = 'button'
      cBtn.className = 'btn btn--outline btn--sm'
      cBtn.textContent = 'Copy'
      cBtn.addEventListener('click', () => copyText(item.value, `Copied sealed value for "${item.key}"!`))

      kRow.append(meta, cBtn)
      list.appendChild(kRow)
    }

    keysCard.append(keysHeader, list)
    el.resultsContainer.append(card, keysCard)
  })
}

function renderAll() {
  el.blockingBanner.textContent = state.blockingError
  el.blockingBanner.classList.toggle('hidden', !state.blockingError)
  renderClusterHeader()
  renderScopeAndTarget()
  renderNamespaceListbox()
  renderPairs()
  renderActionBar()
  renderResults()
}

// ---------- Sealing Action ----------

async function encodeEntriesForAPI(entries) {
  return Promise.all(
    entries.map(async (entry) => {
      if (entry.mode === 'file' && entry.file) {
        const buf = new Uint8Array(await entry.file.arrayBuffer())
        return { key: entry.key, file: bytesToBase64(buf) }
      }
      return { key: entry.key, value: utf8ToBase64(entry.value) }
    })
  )
}

async function mapWithLimit(items, limit, fn) {
  const results = new Array(items.length)
  let nextIdx = 0
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIdx < items.length) {
      const i = nextIdx++
      results[i] = await fn(items[i], i)
    }
  })
  await Promise.all(workers)
  return results
}

async function handleSealSubmit(event) {
  event.preventDefault()
  state.namespaceTouched = true
  state.secretNameTouched = true
  renderScopeAndTarget()
  if (!isFormReady()) return

  state.sealing = true
  renderActionBar()

  try {
    const encoded = await encodeEntriesForAPI(state.entries)
    const targets = namespacesToSeal()
    const clusterToSend = state.clusters.length > 1 ? state.selectedCluster : ''

    const results = await mapWithLimit(targets, PARALLEL_SEAL_LIMIT, async (ns) => {
      const payload = {
        secret: state.secretName,
        namespace: ns,
        scope: state.scope,
        ...(clusterToSend ? { cluster: clusterToSend } : {}),
        secrets: encoded
      }
      try {
        const sealedEntries = await requestJson(joinApiUrl('secrets'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        })
        return { namespace: ns, entries: sealedEntries }
      } catch (err) {
        if (targets.length > 1 && ns) {
          throw new Error(`Namespace "${ns}": ${err.message}`)
        }
        throw err
      }
    })

    state.lastSubmission = {
      secretName: state.secretName,
      scope: state.scope,
      cluster: clusterToSend
    }
    state.results = results
    renderResults()
    window.scrollTo({ top: 0, behavior: 'smooth' })
  } catch (err) {
    showToast(err.message || 'Failed to seal secrets.', 'error', 5500)
  } finally {
    state.sealing = false
    renderActionBar()
  }
}

// ---------- Import Flows ----------

function appendImportedEntries(newEntries) {
  const nonBlank = state.entries.filter((e) => !isEntryBlank(e))
  state.entries = [...nonBlank, ...newEntries]
  renderPairs()
  renderActionBar()
}

async function handleDroppedFiles(fileList) {
  const files = Array.from(fileList || [])
  if (files.length === 0) return

  const imported = []
  const dotenvSources = []
  let binaryCount = 0
  const rejected = []

  for (const file of files) {
    if (file.size > state.config.max_file_size_bytes) {
      rejected.push(`${file.name}: exceeds ${formatBytes(state.config.max_file_size_bytes)}`)
      continue
    }
    const namedEnv = isDotenvFileName(file.name)
    if (namedEnv || file.type === 'text/plain') {
      try {
        const text = await file.text()
        if (namedEnv || looksLikeDotenv(text)) {
          const pairs = parseDotenv(text)
          if (pairs.length === 0) {
            rejected.push(`${file.name}: no KEY=VALUE pairs found`)
          } else {
            for (const p of pairs) imported.push(createEntry({ key: p.key, value: p.value }))
            dotenvSources.push(file.name)
          }
          continue
        }
      } catch {
        rejected.push(`${file.name}: could not read file`)
        continue
      }
    }
    imported.push(createEntry({ key: file.name, file, mode: 'file' }))
    binaryCount++
  }

  if (imported.length > 0) appendImportedEntries(imported)
  if (rejected.length > 0) showToast(rejected.join(' · '), 'error', 5500)
  const keyCount = imported.length - binaryCount
  const parts = []
  if (keyCount > 0) parts.push(`Imported ${keyCount} ${keyCount === 1 ? 'key' : 'keys'} from ${dotenvSources.join(', ')}`)
  if (binaryCount > 0) parts.push(`added ${binaryCount} ${binaryCount === 1 ? 'file' : 'files'}`)
  if (parts.length > 0) showToast(parts.join(' and '))
}

async function openExistingSealedSecretsModal() {
  if (!state.namespaceName || !isDnsLabel(state.namespaceName)) return
  el.existingNsLabel.textContent = state.namespaceName
  el.existingSearchInput.value = ''
  el.existingList.replaceChildren()
  const loading = document.createElement('div')
  loading.className = 'listbox__empty'
  loading.textContent = 'Loading SealedSecrets…'
  el.existingList.appendChild(loading)
  el.existingDialog.showModal()

  try {
    const items = await requestJson(joinApiUrl(`sealed-secrets/${encodeURIComponent(state.namespaceName)}`))
    state.existingSealedSecrets = Array.isArray(items) ? items : []
    renderExistingList('')
  } catch (err) {
    el.existingList.replaceChildren()
    const errDiv = document.createElement('div')
    errDiv.className = 'listbox__empty'
    errDiv.textContent = err.message || 'Failed to load SealedSecrets.'
    el.existingList.appendChild(errDiv)
  }
}

function renderExistingList(query) {
  const q = query.trim().toLowerCase()
  const matches = state.existingSealedSecrets.filter((s) => !q || s.name.toLowerCase().includes(q))
  el.existingList.replaceChildren()
  if (matches.length === 0) {
    const empty = document.createElement('div')
    empty.className = 'listbox__empty'
    empty.textContent = 'No SealedSecrets found in this namespace.'
    el.existingList.appendChild(empty)
    return
  }
  for (const item of matches) {
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'existing-item'
    const nameEl = document.createElement('span')
    nameEl.className = 'existing-item__name'
    nameEl.textContent = item.name
    const keysEl = document.createElement('span')
    keysEl.className = 'existing-item__keys'
    keysEl.textContent = item.keys.length > 0 ? item.keys.join(', ') : '(no keys)'
    btn.append(nameEl, keysEl)
    btn.addEventListener('click', () => {
      el.existingDialog.close()
      const apply = () => {
        state.secretName = item.name
        state.secretNameTouched = true
        state.entries = item.keys.length > 0
          ? item.keys.map((k) => createEntry({ key: k, value: '' }))
          : [createEntry()]
        renderAll()
        showToast(`Imported ${item.keys.length} ${item.keys.length === 1 ? 'key' : 'keys'} from "${item.name}".`)
      }
      const hasData = state.entries.some((e) => !isEntryBlank(e))
      if (hasData) {
        state.pendingOverwriteAction = apply
        el.confirmDialog.showModal()
      } else {
        apply()
      }
    })
    el.existingList.appendChild(btn)
  }
}

// ---------- Event Wiring ----------

function wireEvents() {
  el.themeToggle.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme')
    applyTheme(cur === 'dark' ? 'light' : 'dark')
  })

  el.certPill.addEventListener('click', () => {
    const c = activeClusterObj()
    if (c?.fingerprint) {
      copyText(c.fingerprint, 'Copied certificate SHA-256 fingerprint!')
    }
  })

  el.clusterSelect.addEventListener('change', (e) => {
    state.selectedCluster = e.target.value
    state.newNamespace = false
    state.additionalNamespaces = []
    renderAll()
  })

  el.scopeGroup.addEventListener('click', (e) => {
    const btn = e.target.closest('.segmented__btn')
    if (!btn) return
    const next = btn.dataset.scope
    if (!SCOPES.includes(next)) return
    state.scope = next
    state.scopePickedByUser = true
    if (!scopeNeedsNamespace(next)) {
      state.listboxOpen = false
    }
    renderScopeAndTarget()
    renderActionBar()
  })

  el.namespaceInput.addEventListener('focus', () => {
    if (!isFreeTextNamespace()) {
      state.listboxOpen = true
      state.listboxActiveIndex = -1
      renderNamespaceListbox()
    }
  })

  el.namespaceInput.addEventListener('blur', () => {
    state.namespaceTouched = true
    state.listboxOpen = false
    renderScopeAndTarget()
    renderNamespaceListbox()
    renderActionBar()
  })

  el.namespaceInput.addEventListener('input', (e) => {
    state.namespaceName = e.target.value.trim()
    state.listboxOpen = !isFreeTextNamespace()
    state.listboxActiveIndex = -1
    renderScopeAndTarget()
    renderNamespaceListbox()
    renderActionBar()
  })

  el.namespaceInput.addEventListener('keydown', (e) => {
    if (!state.listboxOpen || isFreeTextNamespace()) return
    const items = sortedNamespaces(state.namespaceName)
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      state.listboxActiveIndex = Math.min(items.length - 1, state.listboxActiveIndex + 1)
      renderNamespaceListbox()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      state.listboxActiveIndex = Math.max(0, state.listboxActiveIndex - 1)
      renderNamespaceListbox()
    } else if (e.key === 'Enter' && state.listboxActiveIndex >= 0 && items[state.listboxActiveIndex]) {
      e.preventDefault()
      state.namespaceName = items[state.listboxActiveIndex]
      state.namespaceTouched = true
      state.listboxOpen = false
      renderAll()
    } else if (e.key === 'Escape') {
      state.listboxOpen = false
      renderNamespaceListbox()
    }
  })

  el.namespaceClearBtn.addEventListener('click', () => {
    state.namespaceName = ''
    state.additionalNamespaces = []
    state.namespaceTouched = true
    renderAll()
    el.namespaceInput.focus()
  })

  el.newNamespaceCheckbox.addEventListener('change', (e) => {
    state.newNamespace = e.target.checked
    state.listboxOpen = false
    renderScopeAndTarget()
    renderNamespaceListbox()
    renderActionBar()
  })

  const commitAdditionalNs = (raw) => {
    const tokens = raw.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean)
    for (const ns of tokens) {
      if (ns === state.namespaceName) continue
      if (!state.additionalNamespaces.includes(ns)) {
        state.additionalNamespaces.push(ns)
      }
    }
    el.additionalNsInput.value = ''
    renderAdditionalNamespaces()
    renderActionBar()
  }

  el.additionalNsInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ',' || e.key === ' ') {
      if (el.additionalNsInput.value.trim()) {
        e.preventDefault()
        commitAdditionalNs(el.additionalNsInput.value)
      }
    } else if (e.key === 'Backspace' && !el.additionalNsInput.value && state.additionalNamespaces.length > 0) {
      state.additionalNamespaces.pop()
      renderAdditionalNamespaces()
      renderActionBar()
    }
  })

  el.additionalNsInput.addEventListener('blur', () => {
    if (el.additionalNsInput.value.trim()) {
      commitAdditionalNs(el.additionalNsInput.value)
    }
  })

  el.secretNameInput.addEventListener('input', (e) => {
    state.secretName = e.target.value
    renderScopeAndTarget()
    renderActionBar()
  })

  el.secretNameInput.addEventListener('blur', () => {
    state.secretNameTouched = true
    renderScopeAndTarget()
    renderActionBar()
  })

  el.secretNameClearBtn.addEventListener('click', () => {
    state.secretName = ''
    state.secretNameTouched = true
    renderScopeAndTarget()
    renderActionBar()
    el.secretNameInput.focus()
  })

  el.secretNameSuggestion.addEventListener('click', () => {
    const fixed = el.secretNameSuggestion.dataset.suggestion
    if (fixed) {
      state.secretName = fixed
      renderScopeAndTarget()
      renderActionBar()
    }
  })

  el.addPairBtn.addEventListener('click', () => {
    const created = createEntry()
    state.entries.push(created)
    renderPairs()
    renderActionBar()
    const input = document.getElementById(`key-input-${created.id}`)
    if (input) input.focus()
  })

  el.removeAllBtn.addEventListener('click', () => {
    state.entries = [createEntry()]
    renderPairs()
    renderActionBar()
  })

  // Drag & drop on pairs panel
  const hasFiles = (e) => Array.from(e.dataTransfer?.types || []).includes('Files')

  el.pairsPanel.addEventListener('dragenter', (e) => {
    if (!hasFiles(e)) return
    e.preventDefault()
    state.dragDepth++
    el.dropOverlay.classList.remove('hidden')
  })
  el.pairsPanel.addEventListener('dragover', (e) => {
    if (!hasFiles(e)) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'copy'
  })
  el.pairsPanel.addEventListener('dragleave', (e) => {
    if (!hasFiles(e)) return
    state.dragDepth = Math.max(0, state.dragDepth - 1)
    if (state.dragDepth === 0) el.dropOverlay.classList.add('hidden')
  })
  el.pairsPanel.addEventListener('drop', (e) => {
    if (!hasFiles(e)) return
    e.preventDefault()
    state.dragDepth = 0
    el.dropOverlay.classList.add('hidden')
    handleDroppedFiles(e.dataTransfer.files)
  })
  // Prevent accidental browser file navigation outside drop target
  window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault() })
  window.addEventListener('drop', (e) => { if (hasFiles(e)) e.preventDefault() })

  // Import .env modal
  const updateDotenvPreview = () => {
    const pairs = parseDotenv(el.dotenvTextarea.value)
    el.dotenvPreviewCount.textContent = pairs.length > 0
      ? `${pairs.length} ${pairs.length === 1 ? 'pair' : 'pairs'} detected`
      : ''
  }

  el.importDotenvBtn.addEventListener('click', () => {
    el.dotenvTextarea.value = ''
    el.dotenvPreviewCount.textContent = ''
    el.dotenvDialog.showModal()
    el.dotenvTextarea.focus()
  })
  el.dotenvTextarea.addEventListener('input', updateDotenvPreview)
  el.dotenvPickFileBtn.addEventListener('click', () => el.dotenvFileInput.click())
  el.dotenvFileInput.addEventListener('change', async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    el.dotenvTextarea.value = await file.text()
    updateDotenvPreview()
    el.dotenvFileInput.value = ''
  })
  el.dotenvApplyBtn.addEventListener('click', () => {
    const pairs = parseDotenv(el.dotenvTextarea.value)
    if (pairs.length === 0) {
      showToast('No valid KEY=VALUE pairs found.', 'error')
      return
    }
    appendImportedEntries(pairs.map((p) => createEntry({ key: p.key, value: p.value })))
    el.dotenvDialog.close()
    showToast(`Imported ${pairs.length} ${pairs.length === 1 ? 'key' : 'keys'} from .env.`)
  })

  // Import existing SealedSecret modal
  el.importExistingBtn.addEventListener('click', openExistingSealedSecretsModal)
  el.existingSearchInput.addEventListener('input', (e) => renderExistingList(e.target.value))

  // Confirm overwrite modal
  el.confirmCancelBtn.addEventListener('click', () => {
    state.pendingOverwriteAction = null
    el.confirmDialog.close()
  })
  el.confirmOkBtn.addEventListener('click', () => {
    const fn = state.pendingOverwriteAction
    state.pendingOverwriteAction = null
    el.confirmDialog.close()
    if (fn) fn()
  })

  // Generic modal close buttons
  for (const btn of document.querySelectorAll('[data-close-dialog]')) {
    btn.addEventListener('click', () => {
      const dlg = document.getElementById(btn.dataset.closeDialog)
      if (dlg) dlg.close()
    })
  }

  // Form submit + keyboard shortcut (Ctrl/Cmd + Enter)
  el.sealForm.addEventListener('submit', handleSealSubmit)
  el.sealForm.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      if (isFormReady()) {
        e.preventDefault()
        el.sealForm.requestSubmit()
      }
    }
  })

  // Results navigation
  el.editSecretsBtn.addEventListener('click', () => {
    state.results = null
    renderResults()
    renderActionBar()
  })

  el.clearResultsBtn.addEventListener('click', () => {
    state.results = null
    state.lastSubmission = null
    state.secretName = ''
    state.secretNameTouched = false
    state.namespaceName = ''
    state.namespaceTouched = false
    state.newNamespace = false
    state.additionalNamespaces = []
    state.scope = SCOPES.includes(state.config.default_scope) ? state.config.default_scope : 'strict'
    state.entries = [createEntry()]
    renderAll()
  })
}

// ---------- Bootstrap ----------

async function init() {
  initTheme()
  state.entries = [createEntry()]

  const isMac = /Mac|iPhone|iPad/i.test(navigator.userAgentData?.platform ?? navigator.platform ?? '')
  el.shortcutHint.textContent = isMac ? '⌘ Enter' : 'Ctrl Enter'

  wireEvents()
  renderAll()

  try {
    const cfg = await requestJson('config.json')
    state.config = { ...state.config, ...cfg }
    if (state.config.display_name) {
      el.displayNameBadge.textContent = state.config.display_name
      el.displayNameBadge.classList.remove('hidden')
      document.title = `kubeseal-webgui · ${state.config.display_name}`
    }
    if (!state.scopePickedByUser && SCOPES.includes(state.config.default_scope)) {
      state.scope = state.config.default_scope
    }
    el.footerVersion.textContent = `kubeseal-webgui-go ${state.config.app_version || 'dev'} (${state.config.engine || 'native-go'})`
  } catch (err) {
    showToast(`Failed to load UI configuration: ${err.message}`, 'error', 5500)
  }

  // Always load clusters so we display the active sealing certificate SHA-256 fingerprint
  try {
    const clusters = await requestJson(joinApiUrl('clusters'))
    if (Array.isArray(clusters) && clusters.length > 0) {
      state.clusters = clusters
      state.selectedCluster = clusters[0].name
    }
  } catch (err) {
    if (state.config.multiple_clusters) {
      state.blockingError = `Failed to fetch configured clusters: ${err.message}`
    }
  }

  // Load namespaces when enabled
  if (state.config.enable_namespace_listing) {
    try {
      const namespaces = await requestJson(joinApiUrl('namespaces'))
      if (Array.isArray(namespaces)) {
        state.namespaces = namespaces
      }
    } catch (err) {
      showToast(`Could not list cluster namespaces: ${err.message}`, 'error', 5500)
    }
  }

  renderAll()
}

init()
