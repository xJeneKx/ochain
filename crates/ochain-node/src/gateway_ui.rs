use std::sync::LazyLock;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GatewayPublicMeta {
    pub chain_name: String,
    pub currency_name: String,
    pub currency_symbol: String,
    pub decimals: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explorer_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_rpc_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obyte_explorer_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game_contract: Option<String>,
    pub faucet_enabled: bool,
    pub faucet_amount_wei: String,
    pub faucet_amount_formatted: String,
}

pub fn format_wei_amount(wei: u128) -> String {
    const WEI_PER_TOKEN: u128 = 1_000_000_000_000_000_000;
    let whole = wei / WEI_PER_TOKEN;
    let frac = wei % WEI_PER_TOKEN;
    if frac == 0 {
        return whole.to_string();
    }
    let frac_str = format!("{frac:018}");
    let trimmed = frac_str.trim_end_matches('0');
    format!("{whole}.{trimmed}")
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn sanitize_http_url(url: &str) -> Option<String> {
    crate::http_util::validate_http_url(url, "gateway URL").ok()
}

fn sanitize_meta_urls(meta: &GatewayPublicMeta) -> GatewayPublicMeta {
    let mut clean = meta.clone();
    clean.explorer_url = clean.explorer_url.as_deref().and_then(sanitize_http_url);
    clean.public_rpc_url = clean.public_rpc_url.as_deref().and_then(sanitize_http_url);
    clean.obyte_explorer_url = clean
        .obyte_explorer_url
        .as_deref()
        .and_then(sanitize_http_url);
    clean
}

fn render_heading_brand(raw_name: &str) -> (String, String, String) {
    let trimmed = raw_name.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("ochain")
        || trimmed.eq_ignore_ascii_case("ochain testnet")
    {
        (
            "Ochain Testnet Faucet".to_string(),
            "Transaction | Ochain Testnet Explorer".to_string(),
            "Ochain <span>Testnet</span>".to_string(),
        )
    } else {
        let base_name = if trimmed.len() >= 7
            && trimmed.is_char_boundary(trimmed.len() - 7)
            && trimmed[trimmed.len() - 7..].eq_ignore_ascii_case(" faucet")
        {
            let prefix = trimmed[..trimmed.len() - 7].trim();
            if prefix.is_empty() { trimmed } else { prefix }
        } else {
            trimmed
        };
        let escaped = escape_html(base_name);
        (
            format!("{escaped} Faucet"),
            format!("Transaction | {escaped} Explorer"),
            format!("<span>{escaped}</span>"),
        )
    }
}

const CLASSIC_BASE_CSS: &str = r##":root {
  --button-blue: #1560bd;
  --button-border: #3185ee;
  --border-input: #738276;
  --border-card: #d7dfd5;
  --bg-page: #f5f5ed;
  --text-main: #19271f;
  --text-muted: #4b5d53;
  --text-ok: #245943;
  --text-err: #942f2c;
  --bg-err: #fdf4f4;
  color-scheme: light;
  background: var(--bg-page);
  color: var(--text-main);
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
.visually-hidden:where(:not(:focus-within, :active)) {
  position: absolute !important;
  clip-path: inset(50%) !important;
  overflow: hidden !important;
  width: 1px !important;
  height: 1px !important;
  margin: -1px !important;
  padding: 0 !important;
  border: 0 !important;
  white-space: nowrap !important;
}
.tabular { font-variant-numeric: tabular-nums; }
main { width: min(100% - 2rem, 42rem); margin: 3.5rem auto; }
h1 {
  margin: 0 0 1.25rem;
  font-size: clamp(1.8rem, 6vw, 2.7rem);
  line-height: 1.1;
  letter-spacing: -0.04em;
}
h1 span { color: var(--button-blue); }
h2 { margin: 0 0 0.65rem; font-size: 1.25rem; }
.panel-stack > section { margin-top: 1rem; }
form, section {
  border: 1px solid var(--border-card);
  border-radius: 1rem;
  padding: 1.35rem;
  background: #fff;
}
section { margin-top: 1rem; }
.panel-stack > form { margin-top: 0; }
.panel-stack > section:first-child { margin-top: 0; }
.label-row {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 0.75rem;
  margin-bottom: 0.45rem;
}
label { display: block; font-weight: 650; }
input, button { font: inherit; border-radius: 0.6rem; }
input {
  width: 100%;
  min-block-size: 48px;
  padding: 0.65rem 0.85rem;
  font-size: max(1rem, 1em);
  font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  border: 1.5px solid var(--border-input);
  background: #fff;
  color: inherit;
}
input:is(:user-invalid, .user-invalid-fallback) {
  border-color: var(--text-err);
  background: var(--bg-err);
}
input:is(:user-valid, .user-valid-fallback) {
  border-color: var(--text-ok);
}
.field-error {
  display: none;
  margin: 0.45rem 0 0;
  color: var(--text-err);
  font-size: 0.875rem;
  font-weight: 500;
}
input:is(:user-invalid, .user-invalid-fallback) + .field-error { display: block; }
button {
  color: #fff;
  background: var(--button-blue);
  border: 1px solid var(--button-border);
  cursor: pointer;
  min-block-size: 48px;
  padding: 0.65rem 0.95rem;
  margin-top: 0.85rem;
  font-weight: 650;
  transition: background-color 150ms ease, border-color 150ms ease, opacity 150ms ease;
}
button:hover:where(:not(:disabled, [aria-disabled="true"])) {
  background: #104e9c;
}
button:disabled,
button[aria-disabled="true"] { opacity: 0.55; cursor: default; }
:where(a, button, input, [tabindex]):focus-visible {
  outline: 3px solid var(--button-border);
  outline-offset: 3px;
}
.tablist {
  display: flex;
  overflow-x: auto;
  gap: 0.25rem;
  border-block-end: 1px solid var(--border-card);
  margin-block-end: 1.15rem;
}
[role="tab"] {
  position: relative;
  flex: none;
  margin: 0;
  border: 0;
  border-radius: 0.5rem 0.5rem 0 0;
  background: transparent;
  color: var(--text-muted);
  padding: 0.65rem 1.05rem;
  min-block-size: 48px;
  font-weight: 600;
  transition: background-color 150ms cubic-bezier(0.22, 1, 0.36, 1), color 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
[role="tab"]:hover:where(:not(:disabled, [aria-selected="true"])) {
  background: #e6ecf5;
  color: var(--text-main);
}
[role="tab"][aria-selected="true"],
[role="tab"][aria-selected="true"]:hover {
  background: transparent;
  color: var(--button-blue);
}
[role="tab"][aria-selected="true"]::after {
  content: "";
  position: absolute;
  inset: auto 0 0;
  border-block-end: 3px solid var(--button-blue);
}
.secondary { background: transparent; color: var(--button-blue); }
.secondary:hover:not(:disabled):not([aria-disabled="true"]) { background: #f2f7fd; }
.text-btn {
  background: transparent;
  border: 0;
  color: var(--button-blue);
  padding: 0.25rem 0.15rem;
  margin: 0;
  min-block-size: 36px;
  font-size: 0.875rem;
  font-weight: 600;
  text-decoration: underline;
  text-underline-offset: 0.18em;
}
.text-btn:hover { background: transparent; color: #104e9c; }
.copy-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  flex: none;
}
.copy-btn {
  background: transparent;
  color: var(--button-blue);
  border: 1px solid var(--border-input);
  border-radius: 0.45rem;
  min-block-size: 32px;
  min-inline-size: 48px;
  padding: 0.15rem 0.55rem;
  margin: 0;
  font-size: 0.875rem;
  font-weight: 600;
}
.copy-btn:hover { background: #f2f7fd; border-color: var(--button-blue); }
.copy-btn[data-copied] { border-color: var(--text-ok); color: var(--text-ok); }
.copy-tip {
  position: absolute;
  inset-block-end: calc(100% + 0.35rem);
  inset-inline-end: 0;
  padding: 0.15rem 0.45rem;
  border-radius: 0.35rem;
  background: var(--text-main);
  color: #fff;
  font-size: 0.875rem;
  white-space: nowrap;
  pointer-events: none;
  opacity: 0;
  transition: opacity 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
.copy-btn:is([data-copied], [data-failed]) + .copy-tip { opacity: 1; }
.hint, dt { color: var(--text-muted); font-size: 0.875rem; }
.hint { margin: 0.7rem 0 0; }
.lead-note { margin: 0 0 1rem; color: var(--text-muted); max-inline-size: 65ch; }
#claim-status, #transaction-status, #game-status { margin: 0.85rem 0 0; color: var(--text-ok); font-weight: 650; }
#claim-status[data-failed="true"], #transaction-status[data-failed="true"], #game-status[data-failed="true"] { color: var(--text-err); }
#network-status[data-failed="true"] { color: var(--text-err); font-weight: 600; }
#obyte-wait:not([hidden]) {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  margin: 0.35rem 0 0;
}
#obyte-wait::before {
  content: "";
  flex: none;
  width: 0.85em;
  height: 0.85em;
  border: 2px solid var(--border-card);
  border-top-color: var(--button-blue);
  border-radius: 50%;
}
@media (prefers-reduced-motion: no-preference) {
  #obyte-wait::before { animation: obyte-wait-spin 0.9s linear infinite; }
}
@keyframes obyte-wait-spin { to { transform: rotate(1turn); } }
.tx-row {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  margin-top: 0.5rem;
}
.dd-copy {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  min-width: 0;
}
.dd-copy span:first-child { overflow-wrap: anywhere; }
.muted-dd { color: var(--text-muted); }
dl { margin: 0; }
dl div {
  display: grid;
  grid-template-columns: 6rem minmax(0, 1fr);
  align-items: baseline;
  gap: 0.5rem;
  padding: 0.25rem 0;
}
dd { margin: 0; min-width: 0; }
code, dd { overflow-wrap: anywhere; }
code {
  font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 0.875rem;
}
a { color: var(--button-blue); }
.explorer-links { display: flex; flex-wrap: wrap; column-gap: 1rem; }
.explorer-links a { margin-top: 0.45rem; font-size: 0.875rem; font-weight: 600; }
.back-link { margin-top: 1rem; }
.stat-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 0.75rem;
  padding: 0.85rem 0;
  border-block: 1px solid var(--border-card);
  margin-bottom: 1rem;
}
.stat-item { min-width: 0; }
.stat-label { display: block; color: var(--text-muted); font-size: 0.875rem; }
.stat-value {
  display: block;
  font-size: 1.25rem;
  font-weight: 700;
  line-height: 1.2;
  margin-top: 0.15rem;
}
.stat-sub {
  display: block;
  color: var(--text-muted);
  font-size: 0.875rem;
  margin-top: 0.15rem;
  overflow-wrap: anywhere;
}
.dice-stage {
  display: flex;
  align-items: center;
  gap: 1rem;
  margin-bottom: 0.9rem;
}
#dice-svg {
  flex: none;
  background: var(--bg-page);
  border: 1.5px solid var(--border-card);
  border-radius: 0.85rem;
  transition: border-color 160ms cubic-bezier(0.22, 1, 0.36, 1);
}
#dice-svg .dice-body { fill: #fff; }
#dice-svg .pip {
  opacity: 0;
  fill: var(--text-main);
  transition: opacity 150ms cubic-bezier(0.22, 1, 0.36, 1);
}
#dice-svg .dice-idle { fill: var(--text-muted); font-size: 24px; font-weight: 700; }
#dice-svg:not([data-face="0"]) .dice-idle { opacity: 0; }
#dice-svg[data-face="1"] .pip-c { opacity: 1; }
#dice-svg[data-face="2"] .pip-tr,
#dice-svg[data-face="2"] .pip-bl { opacity: 1; }
#dice-svg[data-face="3"] .pip-tr,
#dice-svg[data-face="3"] .pip-c,
#dice-svg[data-face="3"] .pip-bl { opacity: 1; }
#dice-svg[data-face="4"] .pip-tl,
#dice-svg[data-face="4"] .pip-tr,
#dice-svg[data-face="4"] .pip-bl,
#dice-svg[data-face="4"] .pip-br { opacity: 1; }
#dice-svg[data-face="5"] .pip-tl,
#dice-svg[data-face="5"] .pip-tr,
#dice-svg[data-face="5"] .pip-c,
#dice-svg[data-face="5"] .pip-bl,
#dice-svg[data-face="5"] .pip-br { opacity: 1; }
#dice-svg[data-face="6"] .pip-tl,
#dice-svg[data-face="6"] .pip-ml,
#dice-svg[data-face="6"] .pip-bl,
#dice-svg[data-face="6"] .pip-tr,
#dice-svg[data-face="6"] .pip-mr,
#dice-svg[data-face="6"] .pip-br { opacity: 1; }
#dice-svg[data-rolling="true"] { border-color: var(--button-blue); }
@media (prefers-reduced-motion: no-preference) {
  #dice-svg[data-rolling="true"] {
    animation: dice-roll-spin 220ms cubic-bezier(0.22, 1, 0.36, 1) infinite alternate;
  }
}
@keyframes dice-roll-spin {
  0% { transform: rotate(-6deg) scale(0.96); }
  100% { transform: rotate(8deg) scale(1.03); }
}
.dice-meta { min-width: 0; }
#roll-result { margin: 0; font-size: 1.25rem; font-weight: 700; line-height: 1.2; }
#roll-sub { margin: 0.2rem 0 0; color: var(--text-muted); font-size: 0.875rem; }
.track-frame {
  border: 1px solid var(--border-card);
  border-radius: 0.85rem;
  background: var(--bg-page);
  padding: 0;
  margin-bottom: 1rem;
  overflow: hidden;
}
.track-svg { display: block; width: 100%; height: auto; }
.track-rail { stroke: var(--border-card); stroke-width: 4; }
.track-cell .cell-box { fill: #fff; stroke: var(--border-card); stroke-width: 1.75; }
.track-cell.is-trail .cell-box { fill: #eef4fc; stroke: #a9c7ee; }
.track-cell.is-current .cell-box { fill: #e3effd; stroke: var(--button-blue); stroke-width: 2.5; }
.track-cell.is-record .cell-box { stroke: var(--text-ok); }
.track-cell .cell-num {
  fill: var(--text-main);
  font-size: 20px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.track-cell .cell-step-dot { fill: #7aaeed; }
.track-cell .cell-milestone-dot { fill: var(--border-input); }
.track-cell .cell-record-flag { fill: var(--text-ok); }
.track-pawn .pawn-halo {
  fill: rgba(21, 96, 189, 0.18);
  stroke: var(--button-blue);
  stroke-width: 1.5;
}
.track-pawn .pawn-body { fill: var(--button-blue); }
.track-pawn .pawn-core { fill: #fff; }
.demo-controls {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 0.75rem;
  align-items: end;
}
.demo-controls label { margin-bottom: 0.35rem; font-size: 0.875rem; }
.demo-controls input { font-family: inherit; }
.demo-controls button { margin-top: 0; white-space: nowrap; }
.demo-controls input,
.demo-controls button {
  block-size: 48px;
  margin-top: 0;
}
.runner-meta {
  margin-top: 1rem;
  padding-top: 0.9rem;
  border-top: 1px solid var(--border-card);
}
.table-wrapper {
  overflow: auto;
  max-inline-size: 100%;
  max-block-size: min(26rem, 70vh);
  container-type: inline-size;
  margin-top: 0.75rem;
  border: 1px solid var(--border-card);
  border-radius: 0.75rem;
}
.leaderboard-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  --label-2: "Runner";
  --label-3: "Steps";
  --label-4: "Rolls";
  --label-5: "Last roll";
}
.leaderboard-table th,
.leaderboard-table td {
  padding: 0.65rem 0.75rem;
  text-align: left;
  border-bottom: 1px solid var(--border-card);
  vertical-align: middle;
}
.leaderboard-table thead th {
  position: sticky;
  inset-block-start: 0;
  z-index: 2;
  background: var(--bg-page);
  color: var(--text-muted);
  font-size: 0.875rem;
  font-weight: 650;
  white-space: nowrap;
}
.leaderboard-table tbody th {
  position: sticky;
  inset-inline-start: 0;
  z-index: 1;
  background: #fff;
  font-weight: 650;
  white-space: nowrap;
}
.leaderboard-table tbody tr:last-child th,
.leaderboard-table tbody tr:last-child td { border-bottom: 0; }
.leaderboard-table tr.is-self th,
.leaderboard-table tr.is-self td { background: #f2f7fd; }
.leaderboard-table .num { text-align: right; white-space: nowrap; }
.runner-name { font-weight: 600; }
.runner-subaddr { color: var(--text-muted); }
.muted-cell { color: var(--text-muted); text-align: center; padding: 1rem; }
@container (width < 28rem) {
  .table-wrapper { border: 0; max-block-size: none; }
  .leaderboard-table,
  .leaderboard-table thead,
  .leaderboard-table tbody,
  .leaderboard-table tr,
  .leaderboard-table th,
  .leaderboard-table td { display: block; }
  .leaderboard-table thead { display: none; }
  .leaderboard-table tbody tr {
    margin-block-end: 0.75rem;
    border: 1px solid var(--border-card);
    border-radius: 0.75rem;
    overflow: hidden;
    background: #fff;
  }
  .leaderboard-table tbody tr:last-child { margin-block-end: 0; }
  .leaderboard-table tbody th {
    position: sticky;
    inset-block-start: 0;
    z-index: 2;
    background: var(--bg-page);
  }
  .leaderboard-table tbody td {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 0.75rem;
    text-align: right;
  }
  .leaderboard-table tbody tr td:last-child { border-bottom: 0; }
  .leaderboard-table td:nth-child(2)::before { content: var(--label-2) ": "; font-weight: 600; color: var(--text-muted); }
  .leaderboard-table td:nth-child(3)::before { content: var(--label-3) ": "; font-weight: 600; color: var(--text-muted); }
  .leaderboard-table td:nth-child(4)::before { content: var(--label-4) ": "; font-weight: 600; color: var(--text-muted); }
  .leaderboard-table td:nth-child(5)::before { content: var(--label-5) ": "; font-weight: 600; color: var(--text-muted); }
  .leaderboard-table td[colspan]::before { content: none; }
}
@media (max-width: 36rem) {
  main { margin: 2rem auto; }
  dl div { grid-template-columns: 5.25rem minmax(0, 1fr); }
  .stat-grid { grid-template-columns: 1fr; gap: 0.65rem; }
  .demo-controls { grid-template-columns: 1fr; }
}
@media (pointer: coarse) {
  input, button { min-block-size: 52px; }
  .demo-controls input,
  .demo-controls button { block-size: 52px; }
  .copy-btn, .text-btn { min-block-size: 44px; }
}
@media (forced-colors: active) {
  form, section, input, .copy-btn, .track-frame, .table-wrapper { border-color: ButtonText; }
  button { border: 2px solid ButtonText; }
  [role="tab"] { border: 1px solid transparent; }
  [role="tab"][aria-selected="true"]::after { border-block-end-color: Highlight; }
  .track-edge-fade { display: none; }
  a { color: LinkText; }
}"##;

/// Shared browser client utilities included into `/app.js` and `/tx.js` (and consumed
/// by `/game.js` when present on the page), deduplicating `data-config` parsing, `/health` &
/// `resolveChainId` memoization, JSON-RPC calls, `/ochain/obyte-finality/` polling, and wei formatting.
const GATEWAY_COMMON_JS: &str = r##"'use strict';
((scope) => {
  if (scope.__OCHAIN_GATEWAY_COMMON__) return;

  const OBYTE_UNIT_RE = /^[A-Za-z0-9+/]{43}=$/;
  let sharedClient = null;

  function parseConfig(el) {
    try {
      return JSON.parse(el?.dataset?.config || '{}') || {};
    } catch {
      return {};
    }
  }

  function isValidObyteUnit(unit) {
    return typeof unit === 'string' && OBYTE_UNIT_RE.test(unit);
  }

  function sanitizeHttpUrl(raw) {
    if (typeof raw !== 'string') return '';
    const trimmed = raw.trim().replace(/\/+$/, '');
    if (!/^https?:\/\//i.test(trimmed) || /[\u0000-\u001f\u007f]/.test(trimmed)) {
      return '';
    }
    return trimmed;
  }

  function formatWei(weiInput, symbol, maxFracDigits = 18) {
    const s = BigInt(weiInput || '0x0').toString().padStart(19, '0');
    const rawFrac = maxFracDigits >= 18 ? s.slice(-18) : s.slice(-18, -18 + maxFracDigits);
    const frac = rawFrac.replace(/0+$/, '');
    return s.slice(0, -18) + (frac ? '.' + frac : '') + ' ' + (symbol || 'OCH');
  }

  function createClient(cfg, explorerLinkEl = null) {
    const rpcUrl = sanitizeHttpUrl(cfg.public_rpc_url) || new URL('/rpc', scope.location.origin).href;
    const explorerOrigin = sanitizeHttpUrl(cfg.explorer_url)
      || (explorerLinkEl ? sanitizeHttpUrl(explorerLinkEl.origin) : '');
    const obyteExplorerOrigin = sanitizeHttpUrl(cfg.obyte_explorer_url) || 'https://explorer.obyte.org';
    const symbol = cfg.currency_symbol || 'OCH';

    let cachedChainId = null;
    let healthInFlight = null;

    async function rpcSingle(method, params = [], timeoutMs = 10000) {
      const response = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const value = await response.json().catch(() => null);
      if (!response.ok || !value) throw new Error('RPC unavailable');
      if (value.error) throw new Error(value.error.message || 'RPC error');
      return value.result;
    }

    async function rpcBatch(calls, timeoutMs = 10000) {
      const payload = calls.map((c, idx) => ({
        jsonrpc: '2.0',
        id: idx + 1,
        method: c.method,
        params: c.params || [],
      }));
      const resp = await fetch(rpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const parsed = await resp.json().catch(() => null);
      if (!resp.ok || !Array.isArray(parsed)) throw new Error('RPC unavailable');
      const byId = new Map(parsed.map((item) => [item.id, item]));
      return calls.map((_, idx) => {
        const item = byId.get(idx + 1);
        if (!item) throw new Error('Incomplete RPC batch reply');
        if (item.error) throw new Error(item.error.message || 'RPC error');
        return item.result;
      });
    }

    async function fetchHealth() {
      if (healthInFlight) return healthInFlight;
      healthInFlight = (async () => {
        try {
          const resp = await fetch('/health', { cache: 'no-store', signal: AbortSignal.timeout(5000) });
          const data = await resp.json().catch(() => null);
          if (data?.status?.chain_id !== undefined) {
            cachedChainId = Number(data.status.chain_id);
          }
          return data;
        } catch {
          return null;
        } finally {
          healthInFlight = null;
        }
      })();
      return healthInFlight;
    }

    async function resolveChainId() {
      if (cachedChainId !== null) return cachedChainId;
      const health = await fetchHealth();
      if (health?.status?.chain_id !== undefined) {
        cachedChainId = Number(health.status.chain_id);
        return cachedChainId;
      }
      const hex = await rpcSingle('eth_chainId', []);
      cachedChainId = Number(BigInt(hex));
      return cachedChainId;
    }

    async function fetchObyteFinality(hash) {
      try {
        const resp = await fetch('/ochain/obyte-finality/' + hash, {
          cache: 'no-store',
          signal: AbortSignal.timeout(5000),
        });
        if (!resp.ok) return null;
        return await resp.json().catch(() => null);
      } catch {
        return null;
      }
    }

    return {
      cfg,
      rpcUrl,
      explorerOrigin,
      obyteExplorerOrigin,
      symbol,
      getChainId: () => cachedChainId,
      rpcSingle,
      rpcBatch,
      fetchHealth,
      resolveChainId,
      fetchObyteFinality,
      formatWei: (val, digits = 18) => formatWei(val, symbol, digits),
    };
  }

  function getOrCreatePageClient(appEl, explorerLinkEl = null) {
    if (!sharedClient) {
      sharedClient = createClient(parseConfig(appEl), explorerLinkEl);
    }
    return sharedClient;
  }

  scope.__OCHAIN_GATEWAY_COMMON__ = {
    parseConfig,
    isValidObyteUnit,
    sanitizeHttpUrl,
    formatWei,
    createClient,
    getOrCreatePageClient,
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);"##;

const GATEWAY_APP_JS: &str = r##"(() => {
  const common = window.__OCHAIN_GATEWAY_COMMON__;
  const appEl = document.getElementById('app');
  const explorerLinkEl = document.getElementById('block-explorer-url');
  const client = common.getOrCreatePageClient(appEl, explorerLinkEl);
  const { cfg, rpcUrl, explorerOrigin, obyteExplorerOrigin } = client;

  const rpcUrlEl = document.getElementById('rpc-url');
  if (rpcUrlEl) rpcUrlEl.textContent = rpcUrl;

  const form = document.getElementById('claim-form');
  const address = document.getElementById('address');
  const useWalletBtn = document.getElementById('use-wallet');
  const claimButton = document.getElementById('claim');
  const statusLine = document.getElementById('claim-status');
  const obyteWait = document.getElementById('obyte-wait');
  const txRow = document.getElementById('tx-row');
  const transaction = document.getElementById('transaction');
  const evmExplorer = document.getElementById('evm-explorer');
  const obyteExplorer = document.getElementById('obyte-explorer');
  const chainIdEl = document.getElementById('chain-id');
  const networkButton = document.getElementById('add-network');
  const networkStatus = document.getElementById('network-status');

  const safeStorageGet = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
  const safeStorageSet = (k, v) => { try { localStorage.setItem(k, v); } catch {} };
  const safeStorageRemove = (k) => { try { localStorage.removeItem(k); } catch {} };
  const claimLabel = claimButton.textContent;
  const preparingLabel = 'Preparing transfer…';
  const maxSavedAgeMs = 5 * 60 * 1000;

  let pollTimer = null;
  let watchedHash = '';
  let submitInFlight = false;
  let hasUserSubmitted = false;
  let lastCopyMessage = '';
  const copyTimers = new WeakMap();

  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  };

  const announcer = document.createElement('div');
  announcer.setAttribute('aria-live', 'polite');
  announcer.classList.add('visually-hidden');
  document.body.append(announcer);
  let announceTimer;
  let announcedField;

  const spokenText = (node) => {
    const copy = node.cloneNode(true);
    copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
    return copy.textContent.replace(/\s+/g, ' ').trim();
  };

  const announceError = (el) => {
    const error = document.getElementById(el.dataset.error);
    if (!error) return;
    const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
    clearTimeout(announceTimer);
    announcer.textContent = '';
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = label + spokenText(error);
    }, 500);
  };

  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const dirtyState = new WeakMap();
  const flagged = new WeakSet();
  const announced = new WeakSet();

  const syncAria = (el, announce = false) => {
    if (!el || !el.matches?.('input, select, textarea')) return;
    const invalid = (supportsUserInvalid && el.matches(':user-invalid'))
      || el.classList.contains('user-invalid-fallback');
    if (invalid) {
      if (announce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute('aria-invalid', 'true');
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
      el.setAttribute('aria-invalid', 'false');
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        clearTimeout(announceTimer);
        announcer.textContent = '';
      }
    }
  };

  const updateFallbackValidity = (input) => {
    const isValid = input.validity.valid;
    input.classList.toggle('user-invalid-fallback', !isValid);
    input.classList.toggle('user-valid-fallback', isValid);
  };

  const handleFallbackEvent = (event) => {
    const input = event.target;
    if (!input || !input.checkValidity) return;
    if (event.type === 'invalid') {
      dirtyState.set(input, { hasInteracted: true, hasBlurred: true });
      updateFallbackValidity(input);
      return;
    }
    if (event.type === 'input' || event.type === 'change') {
      const st = dirtyState.get(input) || { hasInteracted: false, hasBlurred: false };
      st.hasInteracted = true;
      dirtyState.set(input, st);
      if (st.hasBlurred) updateFallbackValidity(input);
    } else if (event.type === 'blur') {
      const st = dirtyState.get(input) || { hasInteracted: false, hasBlurred: false };
      st.hasBlurred = true;
      dirtyState.set(input, st);
      if (st.hasInteracted) updateFallbackValidity(input);
    }
  };

  document.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el));

  if (!supportsUserInvalid) {
    document.addEventListener('blur', handleFallbackEvent, true);
    document.addEventListener('input', handleFallbackEvent);
    document.addEventListener('change', handleFallbackEvent);
    document.addEventListener('invalid', handleFallbackEvent, true);
  }

  document.addEventListener('blur', (e) => syncAria(e.target, true), true);
  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!el || !el.matches?.('input, select, textarea')) return;
    el.setCustomValidity('');
    if (el.validity.valid) el.classList.remove('user-invalid-fallback');
    if (!supportsUserInvalid && dirtyState.get(el)?.hasBlurred) updateFallbackValidity(el);
    if (el.hasAttribute('aria-invalid')) syncAria(el);
  });
  document.addEventListener('change', (e) => syncAria(e.target, true), true);
  document.addEventListener('invalid', (e) => {
    announced.add(e.target);
    syncAria(e.target);
  }, true);

  function legacyCopy(text) {
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.className = 'visually-hidden';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    let message = ok ? 'Copied' : 'Copy failed';
    if (message === lastCopyMessage) message += '\u00A0';
    lastCopyMessage = message;
    tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    requestAnimationFrame(() => { tip.textContent = message; });
    copyTimers.set(button, setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      tip.textContent = '';
    }, 2000));
  }

  async function copyTarget(button, target) {
    if (!target) return;
    const text = target.matches('input, textarea')
      ? target.value.trim()
      : (target.innerText || target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('Copy failed');
      }
      reportCopy(button, true);
    } catch {
      try {
        reportCopy(button, Boolean(legacyCopy(text)));
      } catch {
        reportCopy(button, false);
      }
    }
  }

  document.addEventListener('command', (event) => {
    if (event.command && event.command.startsWith('--copy')) {
      copyTarget(event.source, event.target);
    }
  }, true);

  if (!('CommandEvent' in window)) {
    document.addEventListener('click', (event) => {
      const button = event.target.closest('button[command^="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute('commandfor'));
      copyTarget(button, target);
    });
  }

  function setClaimStatus(text, failed = false) {
    statusLine.textContent = text;
    statusLine.dataset.failed = String(failed);
    statusLine.hidden = false;
  }

  function storageKeyForChain(chainId) {
    return chainId ? `ochain-testnet-claim-${chainId}` : 'ochain-testnet-claim';
  }

  async function resolveAndDisplayChainId() {
    const cid = await client.resolveChainId();
    if (chainIdEl) chainIdEl.textContent = String(cid);
    return cid;
  }

  function showTxDetails(hash) {
    if (!/^0x[0-9a-f]{64}$/i.test(hash)) return;
    transaction.textContent = hash;
    txRow.hidden = false;
    evmExplorer.href = explorerOrigin && /^https?:\/\//i.test(explorerOrigin)
      ? `${explorerOrigin}/tx/${hash}`
      : `/tx/${hash}`;
    evmExplorer.hidden = false;
  }

  async function followTx(hash, startedAt) {
    clearTimeout(pollTimer);
    if (watchedHash !== hash) return;

    const latestChainId = client.getChainId();
    if (Date.now() - startedAt > maxSavedAgeMs) {
      watchedHash = '';
      safeStorageRemove(storageKeyForChain(latestChainId));
      safeStorageRemove('ochain-testnet-claim');
      claimButton.disabled = false;
      claimButton.textContent = claimLabel;
      obyteWait.hidden = true;
      setClaimStatus('Request timed out.', true);
      return;
    }

    try {
      const [receipt, finality] = await Promise.all([
        client.rpcSingle('eth_getTransactionReceipt', [hash]).catch(() => null),
        client.fetchObyteFinality(hash),
      ]);
      if (watchedHash !== hash) return;

      showTxDetails(hash);

      if (!receipt || !receipt.blockNumber) {
        claimButton.disabled = true;
        claimButton.textContent = 'Waiting for block…';
        obyteWait.hidden = true;
        setClaimStatus('Transfer queued. Waiting for block inclusion.');
        pollTimer = setTimeout(() => void followTx(hash, startedAt), 1000);
        return;
      }

      if (receipt.status && receipt.status !== '0x1') {
        watchedHash = '';
        safeStorageRemove(storageKeyForChain(latestChainId));
        safeStorageRemove('ochain-testnet-claim');
        claimButton.disabled = false;
        claimButton.textContent = claimLabel;
        obyteWait.hidden = true;
        setClaimStatus('Transfer failed.', true);
        return;
      }

      if (finality?.phase === 'finalized') {
        watchedHash = '';
        safeStorageRemove(storageKeyForChain(latestChainId));
        safeStorageRemove('ochain-testnet-claim');
        claimButton.disabled = false;
        claimButton.textContent = claimLabel;
        obyteWait.hidden = true;
        setClaimStatus('Transfer finalized');
        if (obyteExplorer && common.isValidObyteUnit(finality?.unit) && /^https?:\/\//i.test(obyteExplorerOrigin)) {
          obyteExplorer.href = `${obyteExplorerOrigin}/#${encodeURIComponent(finality.unit)}`;
          obyteExplorer.hidden = false;
        }
        return;
      }

      claimButton.disabled = true;
      claimButton.textContent = 'Waiting for finality…';
      setClaimStatus('Transfer sent');
      obyteWait.hidden = false;
      pollTimer = setTimeout(() => void followTx(hash, startedAt), 1200);
    } catch {
      if (watchedHash === hash) {
        pollTimer = setTimeout(() => void followTx(hash, startedAt), 2000);
      }
    }
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submitInFlight) return;
    if (!cfg.faucet_enabled || claimButton.getAttribute('aria-disabled') === 'true') {
      setClaimStatus('Faucet disabled on this gateway.', true);
      return;
    }

    address.value = address.value.trim();
    address.setCustomValidity('');
    if (!address.checkValidity()) {
      dirtyState.set(address, { hasInteracted: true, hasBlurred: true });
      address.classList.add('user-invalid-fallback');
      address.classList.remove('user-valid-fallback');
      announced.add(address);
      syncAria(address);
      setClaimStatus('Enter a valid wallet address.', true);
      address.focus();
      return;
    }
    address.classList.remove('user-invalid-fallback');

    submitInFlight = true;
    hasUserSubmitted = true;
    const prevWatch = watchedHash;
    watchedHash = '';
    clearTimeout(pollTimer);
    claimButton.disabled = true;
    claimButton.textContent = preparingLabel;
    txRow.hidden = true;
    evmExplorer.hidden = true;
    if (obyteExplorer) obyteExplorer.hidden = true;
    obyteWait.hidden = true;
    statusLine.hidden = true;

    try {
      const response = await fetch('/faucet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ address: address.value }),
        signal: AbortSignal.timeout(12000),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok || !data?.ok) {
        const msg = response.status === 429
          ? 'Faucet limit reached. Try again later.'
          : response.status === 400
            ? 'Enter a valid wallet address.'
            : response.status === 404
              ? 'Faucet disabled on this gateway.'
              : (data?.error || 'Faucet unavailable. Try again later.');
        throw Object.assign(new Error(msg), { status: response.status });
      }

      const hash = data.tx_hash;
      const startedAt = Date.now();
      watchedHash = hash;
      const cid = client.getChainId() ?? await resolveAndDisplayChainId().catch(() => null);
      safeStorageSet(storageKeyForChain(cid), JSON.stringify({ hash, address: address.value, startedAt }));
      showTxDetails(hash);
      setClaimStatus('Transfer queued. Waiting for block inclusion.');
      void followTx(hash, startedAt);
    } catch (err) {
      claimButton.disabled = false;
      claimButton.textContent = claimLabel;
      setClaimStatus(err?.message || 'Faucet unavailable. Try again later.', true);
      if (prevWatch) {
        watchedHash = prevWatch;
        pollTimer = setTimeout(() => void followTx(prevWatch, Date.now()), 2000);
      }
    } finally {
      submitInFlight = false;
    }
  });

  async function maybePrefillAccount() {
    if (!window.ethereum?.request || address.value.trim()) return;
    try {
      const accounts = await window.ethereum.request({ method: 'eth_accounts' });
      if (Array.isArray(accounts) && accounts[0]) {
        address.value = accounts[0];
        if (!supportsUserInvalid) updateFallbackValidity(address);
        syncAria(address);
      }
    } catch {}
  }

  useWalletBtn.addEventListener('click', async () => {
    networkStatus.hidden = false;
    networkStatus.dataset.failed = 'false';
    if (!window.ethereum?.request) {
      networkStatus.dataset.failed = 'true';
      networkStatus.textContent = 'MetaMask or an injected wallet was not detected in this browser.';
      return;
    }
    try {
      const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
      if (Array.isArray(accounts) && accounts[0]) {
        address.value = accounts[0];
        address.setCustomValidity('');
        address.classList.remove('user-invalid-fallback');
        if (!supportsUserInvalid) updateFallbackValidity(address);
        syncAria(address);
        networkStatus.hidden = true;
        address.focus();
      }
    } catch (err) {
      networkStatus.dataset.failed = 'true';
      networkStatus.textContent = err?.code === 4001
        ? 'Wallet request cancelled.'
        : (err?.message || 'Could not read MetaMask address.');
    }
  });

  networkButton.addEventListener('click', async () => {
    networkStatus.hidden = false;
    networkStatus.dataset.failed = 'false';
    if (!window.ethereum?.request) {
      networkStatus.dataset.failed = 'true';
      networkStatus.textContent = 'MetaMask not detected. Add the network manually using the RPC and Explorer details above.';
      return;
    }
    networkButton.disabled = true;
    networkStatus.textContent = 'Confirm the network request in MetaMask…';
    try {
      const cid = await resolveAndDisplayChainId();
      const chainIdHex = '0x' + BigInt(cid).toString(16);
      const chainName = cfg.chain_name === 'Ochain' ? 'Ochain Testnet' : (cfg.chain_name || 'Ochain Testnet');
      const params = {
        chainId: chainIdHex,
        chainName,
        rpcUrls: [rpcUrl],
        nativeCurrency: {
          name: cfg.currency_name || 'Ochain',
          symbol: cfg.currency_symbol || 'OCH',
          decimals: Number(cfg.decimals || 18),
        },
      };
      if (explorerOrigin) {
        params.blockExplorerUrls = [explorerOrigin];
      }

      await window.ethereum.request({
        method: 'wallet_addEthereumChain',
        params: [params],
      });

      try {
        const current = await window.ethereum.request({ method: 'eth_chainId' });
        if (typeof current === 'string' && current.toLowerCase() !== chainIdHex.toLowerCase()) {
          await window.ethereum.request({
            method: 'wallet_switchEthereumChain',
            params: [{ chainId: chainIdHex }],
          });
        }
      } catch {}

      await maybePrefillAccount();
      networkStatus.dataset.failed = 'false';
      networkStatus.textContent = explorerOrigin
        ? 'Network and explorer settings saved in MetaMask.'
        : 'Network settings saved in MetaMask.';
    } catch (err) {
      networkStatus.dataset.failed = 'true';
      networkStatus.textContent = err?.code === 4001
        ? 'MetaMask request was cancelled.'
        : 'Could not add the network. Enter the details manually.';
    } finally {
      networkButton.disabled = false;
    }
  });

  (async () => {
    const health = await client.fetchHealth();
    if (health?.status?.chain_id !== undefined && chainIdEl) {
      chainIdEl.textContent = String(Number(health.status.chain_id));
    }
    await maybePrefillAccount();
    if (hasUserSubmitted || submitInFlight || watchedHash) return;
    try {
      const cid = client.getChainId();
      const key = storageKeyForChain(cid);
      const saved = JSON.parse(safeStorageGet(key) || safeStorageGet('ochain-testnet-claim'));
      if (saved && /^0x[0-9a-f]{64}$/i.test(saved.hash)) {
        const startedAt = Number(saved.startedAt || 0);
        if (!startedAt || Date.now() - startedAt > maxSavedAgeMs) {
          safeStorageRemove(key);
          safeStorageRemove('ochain-testnet-claim');
          return;
        }
        if (saved.address) {
          address.value = saved.address;
          syncAria(address);
        }
        watchedHash = saved.hash;
        claimButton.disabled = true;
        claimButton.textContent = 'Waiting for block…';
        showTxDetails(saved.hash);
        void followTx(saved.hash, startedAt);
      }
    } catch {}
  })();
})();"##;

const TX_APP_JS: &str = r##"(() => {
  const common = window.__OCHAIN_GATEWAY_COMMON__;
  const appEl = document.getElementById('tx-app');
  const client = common.getOrCreatePageClient(appEl);
  const { explorerOrigin, obyteExplorerOrigin } = client;
  const statusLine = document.getElementById('transaction-status');
  const dl = document.querySelector('dl');
  const hint = document.getElementById('explorer-hint');
  const hash = location.pathname.split('/').pop().toLowerCase();

  async function loadTransaction() {
    const [rpcReplies, finality] = await Promise.all([
      client.rpcBatch([
        { method: 'eth_getTransactionByHash', params: [hash] },
        { method: 'eth_getTransactionReceipt', params: [hash] },
      ]),
      client.fetchObyteFinality(hash),
    ]);

    const [tx, receipt] = rpcReplies;
    if (tx === undefined || receipt === undefined) throw new Error('RPC error');
    if (tx === null) {
      statusLine.dataset.failed = 'false';
      statusLine.textContent = 'Transaction not found.';
      dl.hidden = true;
      return false;
    }
    if ((tx.hash || '').toLowerCase() !== hash) throw new Error('Hash mismatch');

    const blockNum = receipt && receipt.blockNumber ? BigInt(receipt.blockNumber) : null;
    const value = client.formatWei(tx.value, 18);
    const blockText = blockNum !== null ? blockNum.toString() : 'Pending';

    document.getElementById('hash').textContent = hash;
    document.getElementById('from').textContent = tx.from || '';
    document.getElementById('to').textContent = tx.to || 'Contract creation';
    document.getElementById('value').textContent = value;
    document.getElementById('block').textContent = blockText;

    const finalized = finality?.phase === 'finalized' && Boolean(receipt);
    const reverted = Boolean(receipt && receipt.status !== '0x1');
    statusLine.dataset.failed = String(reverted);
    statusLine.textContent = finalized
      ? (reverted ? 'Finalized with execution failure' : 'Finalized successfully')
      : receipt
        ? (reverted ? 'Preliminary execution failed. Waiting for finality.' : 'Preliminary execution. Waiting for finality.')
        : 'Pending';

    dl.hidden = false;

    const links = [];
    if (common.isValidObyteUnit(finality?.unit) && /^https?:\/\//i.test(obyteExplorerOrigin)) {
      const obyteLink = document.createElement('a');
      obyteLink.href = `${obyteExplorerOrigin}/#${encodeURIComponent(finality.unit)}`;
      obyteLink.target = '_blank';
      obyteLink.rel = 'noopener noreferrer';
      obyteLink.textContent = 'View in Obyte Explorer';
      links.push(obyteLink);
    }
    if (explorerOrigin && /^https?:\/\//i.test(explorerOrigin)) {
      const a = document.createElement('a');
      a.href = `${explorerOrigin}/tx/${hash}`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Open in Blockscout Explorer';
      links.push(a);
    }
    if (links.length) {
      hint.replaceChildren(...links.flatMap((el, idx) => (idx > 0 ? [' · ', el] : [el])));
      hint.hidden = false;
    }
    return finalized;
  }

  async function refresh() {
    try {
      if (await loadTransaction()) return;
    } catch {
      statusLine.textContent = 'Could not load the transaction. Retrying.';
    }
    setTimeout(() => void refresh(), 3000);
  }

  void refresh();
})();"##;

pub fn render_gateway_css() -> &'static str {
    CLASSIC_BASE_CSS
}

pub fn render_gateway_js() -> &'static str {
    static BUNDLE: LazyLock<String> =
        LazyLock::new(|| format!("{GATEWAY_COMMON_JS}\n{GATEWAY_APP_JS}"));
    &BUNDLE
}

pub fn render_game_js() -> &'static str {
    concat!(
        include_str!("vendor/ethers-6.15.0.umd.min.js"),
        "\n",
        include_str!("game-contract.js"),
        "\n",
        include_str!("game.js")
    )
}

pub fn render_tx_js() -> &'static str {
    static BUNDLE: LazyLock<String> =
        LazyLock::new(|| format!("{GATEWAY_COMMON_JS}\n{TX_APP_JS}"));
    &BUNDLE
}

pub fn render_gateway_page(meta: &GatewayPublicMeta) -> String {
    let clean_meta = sanitize_meta_urls(meta);
    let (title_prefix, _, heading_brand) = render_heading_brand(&clean_meta.chain_name);
    let currency_symbol = escape_html(&clean_meta.currency_symbol);
    let faucet_amount = escape_html(&clean_meta.faucet_amount_formatted);
    let config_attr =
        escape_html(&serde_json::to_string(&clean_meta).unwrap_or_else(|_| "{}".to_string()));

    let initial_rpc_display = clean_meta
        .public_rpc_url
        .as_deref()
        .map(escape_html)
        .unwrap_or_else(|| "Loading…".to_string());

    let explorer_dd_html = if let Some(url) = clean_meta.explorer_url.as_deref() {
        let escaped = escape_html(url);
        format!(
            r##"<dd><a id="block-explorer-url" href="{escaped}" target="_blank" rel="noopener noreferrer">{escaped}</a></dd>"##
        )
    } else {
        r##"<dd class="muted-dd">Built-in transaction view</dd>"##.to_string()
    };

    let claim_disabled_attr = if clean_meta.faucet_enabled {
        ""
    } else {
        r##" aria-disabled="true""##
    };
    let disabled_hint_html = if clean_meta.faucet_enabled {
        ""
    } else {
        r##"<p class="hint">Faucet is disabled on this gateway (start with <code>OCHAIN_FAUCET_KEY_HEX</code> or <code>--faucet-key-file</code> to enable).</p>"##
    };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="theme-color" content="#f5f5ed">
  <title>{title_prefix}</title>
  <link rel="stylesheet" href="/style.css">
  <script src="/app.js" defer></script>
  <script src="/game.js" defer></script>
</head>
<body>
  <main id="app" data-config="{config_attr}">
    <h1>{heading_brand} Faucet</h1>
    <div class="tabs">
      <div id="gateway-tablist" class="tablist" role="tablist" focusgroup="tablist nomemory" aria-label="Gateway sections">
        <button type="button" role="tab" id="faucet-tab" aria-selected="true" focusgroupstart>Faucet</button>
        <button type="button" role="tab" id="demo-tab" aria-selected="false" tabindex="-1">Speed demo</button>
      </div>

      <div id="faucet-panel" class="tab-panel" role="tabpanel" aria-labelledby="faucet-tab">
        <div class="panel-stack">
          <form id="claim-form" action="/faucet" method="POST" novalidate>
            <div class="label-row">
              <label for="address">Wallet address</label>
              <button id="use-wallet" class="text-btn" type="button">Use MetaMask</button>
            </div>
            <input
              id="address"
              name="address"
              type="text"
              placeholder="0x…"
              maxlength="42"
              minlength="42"
              required
              autocomplete="off"
              autocorrect="off"
              autocapitalize="none"
              spellcheck="false"
              enterkeyhint="send"
              pattern="0x[0-9a-fA-F]{{40}}"
              data-error="address-error"
            >
            <p id="address-error" class="field-error">Error: Enter a valid 42-character EVM address starting with 0x.</p>
            <button id="claim" type="submit"{claim_disabled_attr}>Get {faucet_amount} {currency_symbol}</button>
            {disabled_hint_html}
            <p id="claim-status" role="status" aria-live="polite" hidden></p>
            <p id="obyte-wait" class="hint" hidden>Waiting for stabilization on Obyte…</p>
            <div id="tx-row" class="tx-row" hidden>
              <code id="transaction"></code>
              <span class="copy-wrap">
                <button type="button" class="copy-btn" command="--copy" commandfor="transaction" aria-label="Copy transaction hash">Copy</button>
                <span class="copy-tip" role="status"></span>
              </span>
            </div>
            <div class="explorer-links">
              <a id="evm-explorer" target="_blank" rel="noopener noreferrer" hidden>View EVM transaction</a>
              <a id="obyte-explorer" target="_blank" rel="noopener noreferrer" hidden>View Obyte unit</a>
            </div>
          </form>

          <section aria-labelledby="connection-title">
            <h2 id="connection-title">Network</h2>
            <dl>
              <div>
                <dt>RPC URL</dt>
                <dd class="dd-copy">
                  <span id="rpc-url">{initial_rpc_display}</span>
                  <span class="copy-wrap">
                    <button type="button" class="copy-btn" command="--copy" commandfor="rpc-url" aria-label="Copy RPC URL">Copy</button>
                    <span class="copy-tip" role="status"></span>
                  </span>
                </dd>
              </div>
              <div>
                <dt>Explorer</dt>
                {explorer_dd_html}
              </div>
              <div>
                <dt>Chain ID</dt>
                <dd id="chain-id" class="tabular">…</dd>
              </div>
              <div>
                <dt>Symbol</dt>
                <dd>{currency_symbol}</dd>
              </div>
            </dl>
            <button id="add-network" class="secondary" type="button">Add to MetaMask</button>
            <p id="network-status" class="hint" role="status" aria-live="polite" hidden></p>
          </section>
        </div>
      </div>

      <div id="demo-panel" class="tab-panel" role="tabpanel" aria-labelledby="demo-tab" hidden="until-found">
        <div class="panel-stack">
          <section aria-labelledby="stepper-title">
            <h2 id="stepper-title">Infinite stepper</h2>
            <p class="lead-note">Every roll executes a real on-chain transaction on the StepperGame contract, advances your runner by 1 to 6 cells, and measures live confirmation speed.</p>

            <div class="stat-grid">
              <div class="stat-item">
                <span class="stat-label">Your position</span>
                <strong id="player-steps" class="stat-value tabular">0</strong>
                <span id="player-rolls" class="stat-sub tabular">0 rolls</span>
              </div>
              <div class="stat-item">
                <span class="stat-label">Global record</span>
                <strong id="record-steps" class="stat-value tabular">0</strong>
                <span id="record-holder" class="stat-sub">No rolls yet</span>
              </div>
              <div class="stat-item">
                <span class="stat-label">Confirmation speed</span>
                <strong id="last-latency" class="stat-value tabular">Ready</strong>
                <span id="last-block" class="stat-sub">Waiting for first roll</span>
              </div>
            </div>

            <div class="dice-stage">
              <svg id="dice-svg" viewBox="0 0 72 72" width="72" height="72" aria-hidden="true" data-face="0" data-rolling="false">
                <rect class="dice-body" x="3" y="3" width="66" height="66" rx="14"/>
                <circle class="pip pip-tl" cx="20" cy="20" r="5.5"/>
                <circle class="pip pip-tr" cx="52" cy="20" r="5.5"/>
                <circle class="pip pip-ml" cx="20" cy="36" r="5.5"/>
                <circle class="pip pip-c" cx="36" cy="36" r="5.5"/>
                <circle class="pip pip-mr" cx="52" cy="36" r="5.5"/>
                <circle class="pip pip-bl" cx="20" cy="52" r="5.5"/>
                <circle class="pip pip-br" cx="52" cy="52" r="5.5"/>
                <text class="dice-idle" x="36" y="45" text-anchor="middle">?</text>
              </svg>
              <div class="dice-meta">
                <p id="roll-result">Ready to roll</p>
                <p id="roll-sub" class="tabular">Press Roll dice to send an on-chain transaction.</p>
                <div id="game-tx-row" class="tx-row" hidden>
                  <code id="game-tx-hash"></code>
                  <span class="copy-wrap">
                    <button type="button" class="copy-btn" command="--copy" commandfor="game-tx-hash" aria-label="Copy roll transaction hash">Copy</button>
                    <span class="copy-tip" role="status"></span>
                  </span>
                </div>
                <div class="explorer-links">
                  <a id="game-evm-explorer" target="_blank" rel="noopener noreferrer" hidden>View EVM transaction</a>
                  <a id="game-obyte-explorer" target="_blank" rel="noopener noreferrer" hidden>View Obyte unit</a>
                </div>
              </div>
            </div>

            <div class="track-frame">
              <svg id="track-svg" class="track-svg" viewBox="0 0 640 108" role="img" aria-label="Infinite stepper track">
                <defs>
                  <linearGradient id="track-fade-l" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stop-color="#f5f5ed" stop-opacity="1"/>
                    <stop offset="100%" stop-color="#f5f5ed" stop-opacity="0"/>
                  </linearGradient>
                  <linearGradient id="track-fade-r" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stop-color="#f5f5ed" stop-opacity="0"/>
                    <stop offset="100%" stop-color="#f5f5ed" stop-opacity="1"/>
                  </linearGradient>
                </defs>
                <line class="track-rail" x1="0" y1="54" x2="640" y2="54"/>
                <g id="track-cells"></g>
                <g id="track-pawn" class="track-pawn" transform="translate(256, 43)">
                  <circle class="pawn-halo" cx="0" cy="0" r="13"/>
                  <circle class="pawn-body" cx="0" cy="0" r="8.5"/>
                  <circle class="pawn-core" cx="0" cy="0" r="2.75"/>
                </g>
                <rect class="track-edge-fade" x="0" y="0" width="28" height="108" fill="url(#track-fade-l)" pointer-events="none"/>
                <rect class="track-edge-fade" x="612" y="0" width="28" height="108" fill="url(#track-fade-r)" pointer-events="none"/>
              </svg>
            </div>

            <div class="demo-controls">
              <div>
                <label for="player-name">Runner name</label>
                <input id="player-name" type="text" maxlength="24" placeholder="Optional nickname" autocomplete="off" spellcheck="false">
              </div>
              <button id="roll-btn" type="button">Roll dice</button>
            </div>
            <p id="game-status" role="status" aria-live="polite" hidden></p>

            <div class="runner-meta">
              <dl>
                <div>
                  <dt>Runner</dt>
                  <dd class="dd-copy">
                    <code id="runner-address">Initializing…</code>
                    <span class="copy-wrap">
                      <button type="button" class="copy-btn" command="--copy" commandfor="runner-address" aria-label="Copy runner address">Copy</button>
                      <span class="copy-tip" role="status"></span>
                    </span>
                  </dd>
                </div>
                <div>
                  <dt>Balance</dt>
                  <dd id="runner-balance" class="tabular">…</dd>
                </div>
                <div>
                  <dt>Contract</dt>
                  <dd class="dd-copy">
                    <code id="game-contract-addr">…</code>
                    <span class="copy-wrap">
                      <button type="button" class="copy-btn" command="--copy" commandfor="game-contract-addr" aria-label="Copy contract address">Copy</button>
                      <span class="copy-tip" role="status"></span>
                    </span>
                  </dd>
                </div>
              </dl>
              <div class="explorer-links">
                <a id="runner-explorer" target="_blank" rel="noopener noreferrer" hidden>Runner history</a>
                <a id="game-contract-link" target="_blank" rel="noopener noreferrer" hidden>Contract explorer</a>
              </div>
              <p class="hint">Your browser keeps a dedicated session key funded once by the faucet so every roll signs locally without wallet popups.</p>
            </div>
          </section>

          <section aria-labelledby="leaderboard-title">
            <h2 id="leaderboard-title">Leaderboard</h2>
            <p id="network-totals" class="lead-note tabular">Loading global standings…</p>
            <div tabindex="0" role="region" aria-labelledby="leaderboard-title" class="table-wrapper">
              <table class="leaderboard-table">
                <thead>
                  <tr>
                    <th scope="col">Rank</th>
                    <th scope="col">Runner</th>
                    <th scope="col" class="num">Steps</th>
                    <th scope="col" class="num">Rolls</th>
                    <th scope="col" class="num">Last roll</th>
                  </tr>
                </thead>
                <tbody id="leaderboard-body">
                  <tr>
                    <td colspan="5" class="muted-cell">Loading standings…</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </div>
  </main>
</body>
</html>"##
    )
}

pub fn render_tx_page(meta: &GatewayPublicMeta) -> String {
    let clean_meta = sanitize_meta_urls(meta);
    let (_, tx_title, heading_brand) = render_heading_brand(&clean_meta.chain_name);
    let config_attr =
        escape_html(&serde_json::to_string(&clean_meta).unwrap_or_else(|_| "{}".to_string()));

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="theme-color" content="#f5f5ed">
  <title>{tx_title}</title>
  <link rel="stylesheet" href="/style.css">
  <script src="/tx.js" defer></script>
</head>
<body>
  <main id="tx-app" data-config="{config_attr}">
    <h1>{heading_brand} Explorer</h1>
    <section aria-labelledby="transaction-title">
      <h2 id="transaction-title">Transaction</h2>
      <p id="transaction-status" role="status">Loading transaction…</p>
      <dl hidden>
        <div><dt>Hash</dt><dd id="hash"></dd></div>
        <div><dt>From</dt><dd id="from"></dd></div>
        <div><dt>To</dt><dd id="to"></dd></div>
        <div><dt>Value</dt><dd id="value"></dd></div>
        <div><dt>Block</dt><dd id="block" class="tabular"></dd></div>
      </dl>
      <p id="explorer-hint" class="hint" hidden></p>
    </section>
    <p class="back-link"><a href="/">Back to faucet</a></p>
  </main>
</body>
</html>"##
    )
}
