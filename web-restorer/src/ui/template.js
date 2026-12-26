import { TOOL_ID, TOOL_VERSION, FORMAT_COMPAT, t } from "./i18n.js";

export function renderAppShell(lang = "zh-CN") {
  return `
<div class="page-shell" id="apate-app">
  <header class="topbar">
    <div class="brand-group">
      <div class="brand-title-row">
        <span class="brand-mark">
          <svg class="brand-icon" viewBox="0 0 32 32" fill="none" aria-hidden="true">
            <rect x="2" y="2" width="28" height="28" rx="8" fill="#07144D" stroke="#3F7CFF" stroke-width="1.5"/>
            <path d="M16 7L24 23H20.2L18.4 19.2H13.6L11.8 23H8L16 7ZM16 12.1L14.5 16.4H17.5L16 12.1Z" fill="#F8FAFF"/>
          </svg>
          <h1 class="brand-name" data-i18n="brandName">${t(lang, "brandName")}</h1>
        </span>
        <span class="brand-subtitle" data-i18n="brandSubtitle">${t(lang, "brandSubtitle")}</span>
      </div>
      <div class="brand-meta">
        <span data-i18n="compatTag">${t(lang, "compatTag")}</span>
        <span class="pill" data-i18n-version>${t(lang, "versionLabel", { version: TOOL_VERSION })}</span>
        <span class="pill pill-offline">
          <span class="pill-dot" aria-hidden="true"></span>
          <span data-i18n="offlinePill">${t(lang, "offlinePill")}</span>
        </span>
      </div>
    </div>
    <button
      type="button"
      id="lang-toggle"
      class="lang-btn"
      aria-label="${t(lang, "langToggleAria")}"
    >${t(lang, "langToggleLabel")}</button>
  </header>

  <section class="notice-banner" aria-labelledby="banner-heading">
    <svg class="notice-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2.5L3 6.5V12C3 17.2 6.8 21.6 12 22.8C17.2 21.6 21 17.2 21 12V6.5L12 2.5Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
      <path d="M12 8V13" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
      <circle cx="12" cy="16.5" r="1" fill="currentColor"/>
    </svg>
    <div class="notice-content">
      <h2 class="notice-title" id="banner-heading" data-i18n="bannerHeading">${t(lang, "bannerHeading")}</h2>
      <p class="notice-text" data-i18n="bannerLine1">${t(lang, "bannerLine1")}</p>
      <p class="notice-text" data-i18n="bannerLine2">${t(lang, "bannerLine2")}</p>
    </div>
  </section>

  <main>
    <section class="panel" id="picker-panel" aria-labelledby="step1-title">
      <h2 class="section-heading" id="step1-title" data-i18n="step1Title">${t(lang, "step1Title")}</h2>
      <p class="section-hint" data-i18n="step1Hint">${t(lang, "step1Hint")}</p>

      <div
        id="dropzone"
        class="dropzone"
        role="button"
        tabindex="0"
        aria-describedby="drop-sub"
      >
        <svg class="drop-icon" viewBox="0 0 40 40" fill="none" aria-hidden="true">
          <rect x="7" y="5" width="26" height="30" rx="5" stroke="currentColor" stroke-width="1.8" stroke-opacity="0.85"/>
          <path d="M20 26V14M20 14L14.8 19.2M20 14L25.2 19.2" stroke="#3F7CFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <p class="drop-title" data-i18n="dropTitle">${t(lang, "dropTitle")}</p>
        <p class="drop-sub" id="drop-sub" data-i18n="dropSub">${t(lang, "dropSub")}</p>
        <div class="picker-actions">
          <button type="button" id="pick-primary-btn" class="btn btn-primary" data-i18n="pickPrimary">${t(lang, "pickPrimary")}</button>
          <button type="button" id="pick-fallback-btn" class="btn btn-secondary" data-i18n="pickFallback" hidden>${t(lang, "pickFallback")}</button>
        </div>
      </div>
      <input type="file" id="file-input" class="sr-only" tabindex="-1" aria-hidden="true">
      <div id="file-input-host" class="sr-only" aria-hidden="true"></div>

      <p class="picker-note" id="picker-capability-note"></p>

      <div class="cap-grid" aria-label="${t(lang, "envTitle")}">
        <div class="cap-item">
          <div class="cap-label" data-i18n="envSaveModeLabel">${t(lang, "envSaveModeLabel")}</div>
          <div class="cap-value" id="cap-save-mode"></div>
        </div>
        <div class="cap-item">
          <div class="cap-label" data-i18n="envEngineLabel">${t(lang, "envEngineLabel")}</div>
          <div class="cap-value" id="cap-engine-mode"></div>
        </div>
        <div class="cap-item">
          <div class="cap-label" data-i18n="envSourceGuardLabel">${t(lang, "envSourceGuardLabel")}</div>
          <div class="cap-value" id="cap-source-guard"></div>
        </div>
      </div>
    </section>

    <section class="panel panel-strong" id="inspecting-panel" hidden aria-live="polite" style="margin-top: 16px;">
      <div class="inline-loading">
        <span class="spinner" aria-hidden="true"></span>
        <div>
          <h2 class="section-heading" style="margin-bottom: 2px;" data-i18n="inspectingTitle">${t(lang, "inspectingTitle")}</h2>
          <p class="section-hint" style="margin-bottom: 0;" data-i18n="inspectingSub">${t(lang, "inspectingSub")}</p>
        </div>
      </div>
    </section>

    <section class="panel panel-strong" id="inspect-panel" hidden aria-labelledby="inspect-title" style="margin-top: 16px;">
      <h2 class="section-heading" id="inspect-title" data-i18n="inspectTitle">${t(lang, "inspectTitle")}</h2>

      <div id="confidence-box" class="confidence-box" role="status" aria-live="polite">
        <div class="confidence-head" id="confidence-head"></div>
        <p class="confidence-body" id="confidence-body"></p>
        <label id="structure-ack-wrap" class="ack-label" hidden>
          <input type="checkbox" id="structure-ack-checkbox">
          <span data-i18n="structureAckLabel">${t(lang, "structureAckLabel")}</span>
        </label>
      </div>

      <dl class="meta-list">
        <div class="meta-row meta-row-wide">
          <dt data-i18n="selectedFileLabel">${t(lang, "selectedFileLabel")}</dt>
          <dd id="meta-filename" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="originalSizeLabel">${t(lang, "originalSizeLabel")}</dt>
          <dd id="meta-original-size" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="outputSizeLabel">${t(lang, "outputSizeLabel")}</dt>
          <dd id="meta-output-size" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="maskLengthLabel">${t(lang, "maskLengthLabel")}</dt>
          <dd id="meta-mask-length" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="recognizedMaskLabel">${t(lang, "recognizedMaskLabel")}</dt>
          <dd id="meta-mask-name"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="savedHeadLabel">${t(lang, "savedHeadLabel")}</dt>
          <dd id="meta-saved-head" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="tailStartLabel">${t(lang, "tailStartLabel")}</dt>
          <dd id="meta-tail-start" class="mono"></dd>
        </div>
        <div class="meta-row meta-row-wide">
          <dt id="suggested-name-label" data-i18n="suggestedNameLabel">${t(lang, "suggestedNameLabel")}</dt>
          <dd>
            <span id="meta-suggested-name" class="mono"></span>
            <label for="output-name-input" class="cap-label" style="display: block; margin-top: 8px;" data-i18n="outputNameInputLabel">${t(lang, "outputNameInputLabel")}</label>
            <input type="text" id="output-name-input" class="text-input mono" autocomplete="off" spellcheck="false">
          </dd>
          <p class="action-hint" style="margin-top: 6px;" data-i18n="suggestedNameNote">${t(lang, "suggestedNameNote")}</p>
        </div>
        <div class="meta-row meta-row-wide">
          <dt data-i18n="saveModeRowLabel">${t(lang, "saveModeRowLabel")}</dt>
          <dd id="meta-save-mode"></dd>
        </div>
      </dl>

      <p class="rule-note" data-i18n="singleLayerNotice">${t(lang, "singleLayerNotice")}</p>

      <div id="blob-limit-warning" class="warning-box" hidden role="alert">
        <strong data-i18n="blobLimitWarningTitle">${t(lang, "blobLimitWarningTitle")}</strong>
        <span id="blob-limit-warning-body"></span>
      </div>

      <div class="action-stack">
        <button type="button" id="save-btn" class="btn btn-primary btn-cta-lg" disabled></button>
        <p class="action-hint" id="save-action-hint" data-i18n="saveActionDownloadHint">${t(lang, "saveActionDownloadHint")}</p>
        <p class="action-hint action-hint-warn" id="save-manual-guard-hint" hidden></p>
        <div class="action-subrow">
          <button type="button" id="inspect-choose-another-btn" class="btn btn-secondary btn-sm" data-i18n="chooseAnotherBtn">${t(lang, "chooseAnotherBtn")}</button>
        </div>
      </div>
    </section>

    <section class="panel panel-strong" id="saving-panel" hidden aria-live="polite" style="margin-top: 16px;">
      <div class="inline-loading" style="margin-bottom: 12px;">
        <span class="spinner" aria-hidden="true"></span>
        <h2 class="section-heading" style="margin-bottom: 0;" data-i18n="savingTitle">${t(lang, "savingTitle")}</h2>
      </div>
      <div class="progress-wrap">
        <div class="progress-track" role="progressbar" id="progress-track" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
          <div class="progress-bar" id="progress-bar"></div>
        </div>
        <div class="progress-stats">
          <span id="progress-phase"></span>
          <span id="progress-bytes" class="mono"></span>
        </div>
      </div>
      <div class="button-row" style="margin-top: 16px;">
        <button type="button" id="cancel-btn" class="btn btn-danger" data-i18n="cancelBtn">${t(lang, "cancelBtn")}</button>
      </div>
    </section>

    <section id="cancelled-panel" class="status-card status-cancelled" hidden role="status" aria-live="polite" style="margin-top: 16px;">
      <div class="status-head">
        <svg class="status-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.8"/>
          <path d="M9 9L15 15M15 9L9 15" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
        </svg>
        <h2 class="status-title" data-i18n="cancelledTitle">${t(lang, "cancelledTitle")}</h2>
      </div>
      <p class="status-desc" id="cancelled-body"></p>
      <div id="cancelled-cleanup-warning" class="warning-box" hidden role="alert">
        <strong id="cancelled-cleanup-warning-title" data-i18n="errorStatePossibleLeftoverTitle">${t(lang, "errorStatePossibleLeftoverTitle")}</strong>
        <span id="cancelled-cleanup-warning-body"></span>
      </div>
      <div class="button-row">
        <button type="button" id="cancelled-retry-btn" class="btn btn-secondary" data-i18n="retryBtn">${t(lang, "retryBtn")}</button>
        <button type="button" id="cancelled-choose-btn" class="btn btn-primary" data-i18n="chooseAnotherBtn">${t(lang, "chooseAnotherBtn")}</button>
      </div>
    </section>

    <section id="success-panel" class="status-card status-success" hidden role="status" aria-live="polite" style="margin-top: 16px;">
      <div class="status-head">
        <svg class="status-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.8"/>
          <path d="M8 12.2L10.8 15L16.5 9.2" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <div>
          <h2 class="status-title" id="success-title" data-i18n="successDownloadTitle">${t(lang, "successDownloadTitle")}</h2>
          <p class="status-desc" id="success-subtitle" data-i18n="successDownloadSubtitle">${t(lang, "successDownloadSubtitle")}</p>
        </div>
      </div>

      <dl class="meta-list">
        <div class="meta-row meta-row-wide" id="success-directory-row" hidden>
          <dt data-i18n="successDirectoryLabel">${t(lang, "successDirectoryLabel")}</dt>
          <dd id="success-directory-name" class="mono"></dd>
        </div>
        <div class="meta-row meta-row-wide">
          <dt data-i18n="successOutputNameLabel">${t(lang, "successOutputNameLabel")}</dt>
          <dd id="success-output-name" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="successOutputBytesLabel">${t(lang, "successOutputBytesLabel")}</dt>
          <dd id="success-output-bytes" class="mono"></dd>
        </div>
        <div class="meta-row">
          <dt data-i18n="successSaveModeLabel">${t(lang, "successSaveModeLabel")}</dt>
          <dd id="success-save-mode"></dd>
        </div>
        <div class="meta-row meta-row-wide">
          <dt data-i18n="successShaLabel">${t(lang, "successShaLabel")}</dt>
          <dd class="sha-box">
            <span id="success-sha-value" class="sha-value"></span>
            <button type="button" id="copy-sha-btn" class="btn btn-secondary btn-sm"></button>
          </dd>
        </div>
      </dl>

      <p class="caveat-note" id="success-sha-caveat" data-i18n="successDownloadShaCaveat">${t(lang, "successDownloadShaCaveat")}</p>
      <p class="rule-note" style="margin-top: 0;" data-i18n="successNextLayerHint">${t(lang, "successNextLayerHint")}</p>

      <div class="button-row">
        <button type="button" id="success-pick-next-btn" class="btn btn-primary" data-i18n="successPickNextBtn">${t(lang, "successPickNextBtn")}</button>
        <button type="button" id="success-reinspect-btn" class="btn btn-secondary" data-i18n="successReinspectBtn">${t(lang, "successReinspectBtn")}</button>
      </div>
    </section>

    <section id="error-panel" class="status-card status-error" hidden role="alert" style="margin-top: 16px;">
      <div class="status-head">
        <svg class="status-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M12 3.2L21.2 19.6H2.8L12 3.2Z" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
          <path d="M12 9.5V13.8" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
          <circle cx="12" cy="17" r="1" fill="currentColor"/>
        </svg>
        <h2 class="status-title" id="error-title"></h2>
      </div>
      <p class="status-desc" id="error-body"></p>
      <p class="caveat-note" id="error-file-note" hidden></p>
      <div id="error-cleanup-warning" class="warning-box" hidden role="alert">
        <strong id="error-cleanup-warning-title" data-i18n="errorStatePossibleLeftoverTitle">${t(lang, "errorStatePossibleLeftoverTitle")}</strong>
        <span id="error-cleanup-warning-body"></span>
      </div>
      <p class="caveat-note" id="error-cleanup-note"></p>
      <div class="button-row">
        <button type="button" id="error-retry-btn" class="btn btn-secondary" hidden data-i18n="retryBtn">${t(lang, "retryBtn")}</button>
        <button type="button" id="error-choose-btn" class="btn btn-primary" data-i18n="chooseAnotherBtn">${t(lang, "chooseAnotherBtn")}</button>
      </div>
    </section>
  </main>

  <footer class="page-footer">
    <p data-i18n-footer>${t(lang, "footerNote", { toolId: TOOL_ID, version: TOOL_VERSION, format: FORMAT_COMPAT })}</p>
    <p data-i18n="footerCliNote">${t(lang, "footerCliNote")}</p>
  </footer>
</div>`.trim();
}
