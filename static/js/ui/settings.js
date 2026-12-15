/**
 * Workspace Settings Modal:
 * - General: Language (BG/EN), Theme (System/Dark/Light), Auto-Lock Timer (5/15/30/Off)
 * - Security: Change Master Passphrase, Rotate 2FA (TOTP or backup code), Regenerate 8 Backup Codes
 * - Backup & Export: Encrypted .vault.json export & smart cross-vault re-encrypting import,
 *   and Decrypted Markdown export (secrets redacted by default with explicit plaintext opt-in confirmation).
 *
 * Security invariants:
 * - Pure DOM construction only; zero raw HTML parsing, inline styles, or external URLs.
 * - Zero persistent storage access (delegates theme/lang/autolock to main.js / i18n).
 * - Sensitive inputs and temporary keys cleared from RAM on submit and modal close.
 */

import {
  apiAuthParams,
  apiBackupImport,
  apiChangePassphrase,
  apiRegenerateBackupCodes,
  apiRotate2faConfirm,
  apiRotate2faStart,
  apiVaultBundle,
} from "../api.js";
import {
  KDF_ALGORITHM,
  KDF_ITERATIONS,
  decryptItem,
  derivePassphraseKeys,
  deriveRecoveryKeys,
  encryptItem,
  generateSalt,
  unwrapVaultKey,
  wrapVaultKey,
} from "../crypto.js";
import { getLang, setLang, t } from "../i18n/index.js";
import { exportNoteMarkdown } from "../markdown.js";
import { store } from "../store.js";
import { createIcon } from "./icons.js";
import {
  buildAlert,
  buildBackupCodesDisplay,
  buildErrorSlot,
  buildPassphraseField,
  buildQrAndSecretSection,
  buildStrengthMeter,
  downloadFile,
  el,
  formatApiError,
  openModal,
  showSlotError,
} from "./shared.js";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function validateWrappedPayload(payload) {
  return (
    payload &&
    typeof payload === "object" &&
    Number.isInteger(payload.v) &&
    payload.v >= 1 &&
    typeof payload.iv === "string" &&
    payload.iv.length > 0 &&
    typeof payload.ct === "string" &&
    payload.ct.length > 0
  );
}

function validateBackupArchive(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Invalid backup root");
  }
  const kdf = raw.kdfParams;
  if (
    !kdf ||
    typeof kdf !== "object" ||
    kdf.algorithm !== KDF_ALGORITHM ||
    !Number.isInteger(kdf.iterations) ||
    kdf.iterations < 100000 ||
    typeof kdf.salt !== "string" ||
    kdf.salt.length === 0
  ) {
    throw new Error("Invalid KDF params");
  }
  if (!validateWrappedPayload(raw.wrappedVaultKeyPassphrase)) {
    throw new Error("Invalid wrapped passphrase key");
  }
  if (
    raw.wrappedVaultKeyRecovery != null &&
    !validateWrappedPayload(raw.wrappedVaultKeyRecovery)
  ) {
    throw new Error("Invalid wrapped recovery key");
  }
  if (!Array.isArray(raw.items)) {
    throw new Error("Missing backup items array");
  }

  const seenIds = new Set();
  const normalizedItems = [];
  for (const item of raw.items) {
    if (
      !item ||
      typeof item !== "object" ||
      typeof item.id !== "string" ||
      !UUID_RE.test(item.id) ||
      (item.kind !== "note" && item.kind !== "folder") ||
      !Number.isInteger(item.revision) ||
      item.revision < 1 ||
      !validateWrappedPayload(item.payload)
    ) {
      throw new Error("Invalid backup item");
    }
    const lowerId = item.id.toLowerCase();
    if (seenIds.has(lowerId)) {
      throw new Error("Duplicate backup item ID");
    }
    seenIds.add(lowerId);
    normalizedItems.push({
      id: item.id,
      kind: item.kind,
      revision: item.revision,
      payload: {
        v: item.payload.v,
        iv: item.payload.iv,
        ct: item.payload.ct,
      },
    });
  }

  return {
    kdfParams: {
      algorithm: kdf.algorithm,
      iterations: kdf.iterations,
      salt: kdf.salt,
    },
    wrappedVaultKeyPassphrase: {
      v: raw.wrappedVaultKeyPassphrase.v,
      iv: raw.wrappedVaultKeyPassphrase.iv,
      ct: raw.wrappedVaultKeyPassphrase.ct,
    },
    wrappedVaultKeyRecovery: raw.wrappedVaultKeyRecovery
      ? {
          v: raw.wrappedVaultKeyRecovery.v,
          iv: raw.wrappedVaultKeyRecovery.iv,
          ct: raw.wrappedVaultKeyRecovery.ct,
        }
      : null,
    items: normalizedItems,
  };
}

async function testItemsWithActiveVaultKey(items) {
  if (!store.vaultKey) {
    return false;
  }
  if (items.length === 0) {
    return true;
  }
  try {
    for (const item of items) {
      await decryptItem(store.vaultKey, item.kind, item.id, item.payload);
    }
    return true;
  } catch {
    return false;
  }
}

function getDateStamp() {
  return new Date().toISOString().slice(0, 10);
}

function getSortedActiveNotesForExport() {
  const active = [];
  for (const note of store.notes.values()) {
    if (!note.trashed) {
      active.push(note);
    }
  }
  active.sort((a, b) => {
    const pinDiff = (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0);
    if (pinDiff !== 0) return pinDiff;
    return (Date.parse(b.updatedAt || "") || 0) - (Date.parse(a.updatedAt || "") || 0);
  });
  return active;
}

/**
 * Open the Settings modal (#modal-root).
 *
 * @param {object} [actions]
 */
export function openSettingsModal(actions = {}) {
  if (!store.vaultKey) {
    return () => {};
  }

  const state = {
    tab: "general", // "general" | "security" | "backup"
    busy: false,

    // 2FA rotation state
    rotateStep: 1,
    rotateUseBackup: false,
    rotateData: null,
    rotateBackupCodes: [],

    // Backup codes regeneration
    regenUseBackup: false,
    regenBackupCodes: [],

    // Import state
    importFileName: "",
    importBackup: null,
    importSameVault: true,
    importKeyType: "passphrase", // "passphrase" | "recovery"

    // Plaintext Markdown export confirmation
    includeSecretsInExport: false,
    confirmPlaintextExport: false,
  };

  const clearSensitiveState = () => {
    state.rotateStep = 1;
    state.rotateData = null;
    state.rotateBackupCodes = [];
    state.regenBackupCodes = [];
    state.importBackup = null;
    state.importFileName = "";
    state.includeSecretsInExport = false;
    state.confirmPlaintextExport = false;
  };

  return openModal({
    modalRoot: actions?.modalRoot || null,
    dialogClass: "settings-dialog",
    ariaLabel: t("settings.title"),
    onClose: clearSensitiveState,
    buildContent(dialog, close) {
      const renderModal = () => {
        const header = el(
          "div",
          { class: "modal-header" },
          el("h2", { class: "modal-title", text: t("settings.title") }),
          el(
            "button",
            {
              type: "button",
              class: "icon-btn",
              "aria-label": t("common.close"),
              onClick: close,
            },
            createIcon("x", "icon-sm"),
          ),
        );

        const tabsBar = el(
          "div",
          { class: "settings-tabs", role: "tablist" },
          ...[
            ["general", t("settings.section.general")],
            ["security", t("settings.section.twoFactor")],
            ["backup", t("settings.section.backup")],
          ].map(([tabKey, label]) =>
            el("button", {
              type: "button",
              role: "tab",
              class: state.tab === tabKey ? "settings-tab active" : "settings-tab",
              "aria-selected": state.tab === tabKey ? "true" : "false",
              text: label,
              onClick: () => {
                if (state.busy) return;
                state.tab = tabKey;
                renderModal();
              },
            }),
          ),
        );

        const body = el("div", { class: "modal-body" });
        if (state.tab === "general") {
          renderGeneralTab(body);
        } else if (state.tab === "security") {
          renderSecurityTab(body);
        } else {
          renderBackupTab(body);
        }

        const appVersion =
          typeof actions?.getAppVersion === "function" ? actions.getAppVersion() : "";
        if (appVersion) {
          body.appendChild(
            el("div", {
              class: "settings-version",
              text: `${t("app.title")} · ${appVersion}`,
              title: t("app.version", { version: appVersion }),
            }),
          );
        }

        const footer = el(
          "div",
          { class: "modal-footer" },
          el("button", {
            type: "button",
            class: "btn btn-secondary",
            text: t("common.close"),
            onClick: close,
          }),
        );

        dialog.replaceChildren(header, tabsBar, body, footer);
      };

      function renderGeneralTab(body) {
        const lang = getLang();
        const theme = typeof actions?.getTheme === "function" ? actions.getTheme() : "system";
        const autoLock =
          typeof actions?.getAutoLockMinutes === "function"
            ? actions.getAutoLockMinutes()
            : 15;

        const langGroup = el(
          "div",
          { class: "segmented", role: "group", "aria-label": t("lang.label") },
          ...["en", "bg"].map((code) =>
            el("button", {
              type: "button",
              class: lang === code ? "segmented-btn active" : "segmented-btn",
              "aria-pressed": lang === code ? "true" : "false",
              text: code === "bg" ? t("lang.bg") : t("lang.en"),
              onClick: () => {
                if (typeof actions?.setLang === "function") {
                  actions.setLang(code);
                } else {
                  setLang(code);
                }
                renderModal();
              },
            }),
          ),
        );

        const themeGroup = el(
          "div",
          { class: "segmented", role: "group", "aria-label": t("theme.label") },
          ...[
            ["system", "monitor"],
            ["dark", "moon"],
            ["light", "sun"],
          ].map(([mode, iconName]) =>
            el(
              "button",
              {
                type: "button",
                class: theme === mode ? "segmented-btn active" : "segmented-btn",
                "aria-pressed": theme === mode ? "true" : "false",
                onClick: () => {
                  actions?.setTheme?.(mode);
                  renderModal();
                },
              },
              createIcon(iconName, "icon-xs"),
              el("span", { text: t(`theme.${mode}`) }),
            ),
          ),
        );

        const autoLockSelect = el(
          "select",
          {
            id: "settings-autolock-select",
            class: "select",
            onChange: (e) => {
              const minutes = Number.parseInt(e.target.value, 10);
              actions?.setAutoLockMinutes?.(minutes);
            },
          },
          el("option", { value: "5", text: t("settings.autolock.5m"), selected: autoLock === 5 }),
          el("option", { value: "15", text: t("settings.autolock.15m"), selected: autoLock === 15 }),
          el("option", { value: "30", text: t("settings.autolock.30m"), selected: autoLock === 30 }),
          el("option", { value: "0", text: t("settings.autolock.off"), selected: autoLock === 0 }),
        );

        body.appendChild(
          el(
            "section",
            { class: "settings-section" },
            el("h3", { class: "settings-section-title", text: t("settings.section.general") }),
            el(
              "div",
              { class: "settings-row" },
              el("span", { class: "field-label", text: t("lang.label") }),
              langGroup,
            ),
            el(
              "div",
              { class: "settings-row" },
              el("span", { class: "field-label", text: t("theme.label") }),
              themeGroup,
            ),
          ),
        );

        body.appendChild(
          el(
            "section",
            { class: "settings-section" },
            el("h3", { class: "settings-section-title", text: t("settings.section.security") }),
            el(
              "div",
              { class: "field" },
              el("label", {
                class: "field-label",
                for: "settings-autolock-select",
                text: t("settings.autolock.label"),
              }),
              autoLockSelect,
            ),
          ),
        );
      }

      function renderSecurityTab(body) {
        // 1. Change Master Passphrase
        const currentPassField = buildPassphraseField({
          id: "settings-current-passphrase",
          label: t("settings.passphrase.current"),
          placeholder: t("login.passphrasePlaceholder"),
          autocomplete: "current-password",
        });
        const { meter, update: updateStrength } = buildStrengthMeter("");
        const newPassField = buildPassphraseField({
          id: "settings-new-passphrase",
          label: t("settings.passphrase.new"),
          placeholder: t("setup.passphrase.placeholder"),
          autocomplete: "new-password",
          onInput: (e) => updateStrength(e.target.value),
        });
        const confirmPassField = buildPassphraseField({
          id: "settings-confirm-passphrase",
          label: t("settings.passphrase.confirm"),
          placeholder: t("setup.passphrase.confirmPlaceholder"),
          autocomplete: "new-password",
        });

        const passErrorSlot = buildErrorSlot();
        const passSubmitBtn = el("button", {
          type: "submit",
          class: "btn btn-primary",
          text: t("settings.passphrase.submit"),
        });

        const passForm = el(
          "form",
          {
            class: "auth-form",
            onSubmit: async (e) => {
              e.preventDefault();
              if (state.busy || !store.vaultKey) return;

              const currentPass = currentPassField.input.value;
              const newPass = newPassField.input.value;
              const confirmPass = confirmPassField.input.value;

              if (!currentPass) {
                showSlotError(passErrorSlot, t("error.validation"));
                return;
              }
              if (newPass.length < 12) {
                showSlotError(passErrorSlot, t("setup.passphrase.minLength"));
                return;
              }
              if (newPass !== confirmPass) {
                showSlotError(passErrorSlot, t("setup.passphrase.mismatch"));
                return;
              }

              showSlotError(passErrorSlot, "");
              state.busy = true;
              passSubmitBtn.disabled = true;
              passSubmitBtn.textContent = t("common.loading");

              try {
                const { kdfParams: activeKdf } = await apiAuthParams();
                const { authKey: currentAuthKey, kek: currentKek } =
                  await derivePassphraseKeys(currentPass, activeKdf);

                if (store.wrappedVaultKeyPassphrase) {
                  try {
                    await unwrapVaultKey(store.wrappedVaultKeyPassphrase, currentKek);
                  } catch {
                    showSlotError(passErrorSlot, t("error.wrongPassphrase"));
                    return;
                  }
                }

                const newKdf = {
                  algorithm: KDF_ALGORITHM,
                  iterations: KDF_ITERATIONS,
                  salt: generateSalt(),
                };
                const { authKey: newAuthKey, kek: newKek } =
                  await derivePassphraseKeys(newPass, newKdf);
                const newWrappedVaultKeyPassphrase = await wrapVaultKey(
                  store.vaultKey,
                  newKek,
                );

                await apiChangePassphrase({
                  currentAuthKey,
                  kdfParams: newKdf,
                  newAuthKey,
                  newWrappedVaultKeyPassphrase,
                });

                store.kdfParams = newKdf;
                store.wrappedVaultKeyPassphrase = newWrappedVaultKeyPassphrase;
                currentPassField.input.value = "";
                newPassField.input.value = "";
                confirmPassField.input.value = "";
                updateStrength("");
                actions?.onToast?.(t("settings.passphrase.success"), "success");
              } catch (err) {
                showSlotError(
                  passErrorSlot,
                  formatApiError(err, "error.generic", "error.wrongPassphrase"),
                );
              } finally {
                state.busy = false;
                passSubmitBtn.disabled = false;
                passSubmitBtn.textContent = t("settings.passphrase.submit");
              }
            },
          },
          currentPassField.field,
          newPassField.field,
          meter,
          confirmPassField.field,
          passErrorSlot,
          el("div", { class: "action-row" }, passSubmitBtn),
        );

        body.appendChild(
          el(
            "section",
            { class: "settings-section" },
            el("h3", {
              class: "settings-section-title",
              text: t("settings.section.passphrase"),
            }),
            passForm,
          ),
        );

        const buildAuthVerificationForm = ({
          passId,
          codeId,
          useBackupKey,
          submitLabel,
          errorSlot,
          onVerifiedSubmit,
        }) => {
          const passField = buildPassphraseField({
            id: passId,
            label: t("settings.twoFactor.currentPassphrase"),
            placeholder: t("login.passphrasePlaceholder"),
            autocomplete: "current-password",
          });
          const codeLabel = el("label", {
            class: "field-label",
            for: codeId,
            text: state[useBackupKey]
              ? t("login.backupCodeLabel")
              : t("settings.twoFactor.currentCode"),
          });
          const codeInput = el("input", {
            id: codeId,
            class: state[useBackupKey] ? "input input-mono" : "input input-totp",
            type: "text",
            inputmode: state[useBackupKey] ? "text" : "numeric",
            autocomplete: state[useBackupKey] ? "off" : "one-time-code",
            placeholder: state[useBackupKey]
              ? t("login.backupCodePlaceholder")
              : t("login.totpPlaceholder"),
          });
          const toggleBtn = el("button", {
            type: "button",
            class: "btn-link",
            text: state[useBackupKey] ? t("login.useTotp") : t("login.useBackupCode"),
            onClick: () => {
              state[useBackupKey] = !state[useBackupKey];
              const useBackup = state[useBackupKey];
              codeLabel.textContent = useBackup
                ? t("login.backupCodeLabel")
                : t("settings.twoFactor.currentCode");
              codeInput.className = useBackup ? "input input-mono" : "input input-totp";
              codeInput.setAttribute("inputmode", useBackup ? "text" : "numeric");
              codeInput.setAttribute("autocomplete", useBackup ? "off" : "one-time-code");
              codeInput.setAttribute(
                "placeholder",
                useBackup ? t("login.backupCodePlaceholder") : t("login.totpPlaceholder"),
              );
              toggleBtn.textContent = useBackup ? t("login.useTotp") : t("login.useBackupCode");
            },
          });
          const submitBtn = el("button", {
            type: "submit",
            class: "btn btn-secondary",
            text: submitLabel,
          });

          return el(
            "form",
            {
              class: "auth-form",
              onSubmit: async (e) => {
                e.preventDefault();
                if (state.busy) return;
                const pass = passField.input.value;
                const rawCode = codeInput.value.trim();
                if (!pass || !rawCode) {
                  showSlotError(errorSlot, t("error.validation"));
                  return;
                }
                showSlotError(errorSlot, "");
                state.busy = true;
                submitBtn.disabled = true;
                submitBtn.textContent = t("common.loading");
                try {
                  const { kdfParams } = await apiAuthParams();
                  const { authKey } = await derivePassphraseKeys(pass, kdfParams);
                  const payload = { authKey };
                  if (state[useBackupKey]) {
                    payload.backupCode = rawCode;
                  } else {
                    payload.totpCode = rawCode.replace(/\s+/g, "");
                  }
                  await onVerifiedSubmit(payload, () => {
                    passField.input.value = "";
                    codeInput.value = "";
                  });
                } catch (err) {
                  showSlotError(errorSlot, formatApiError(err));
                } finally {
                  state.busy = false;
                  submitBtn.disabled = false;
                  submitBtn.textContent = submitLabel;
                }
              },
            },
            passField.field,
            el(
              "div",
              { class: "field" },
              codeLabel,
              codeInput,
              el("div", { class: "action-row" }, toggleBtn),
            ),
            errorSlot,
            el("div", { class: "action-row" }, submitBtn),
          );
        };

        // 2. Rotate 2FA Authenticator
        const rotateSection = el("section", { class: "settings-section" });
        rotateSection.appendChild(
          el("h3", {
            class: "settings-section-title",
            text: t("settings.twoFactor.rotateTitle"),
          }),
        );
        const rotateErrorSlot = buildErrorSlot();

        if (state.rotateStep === 1) {
          rotateSection.appendChild(
            buildAuthVerificationForm({
              passId: "settings-rotate-passphrase",
              codeId: "settings-rotate-code",
              useBackupKey: "rotateUseBackup",
              submitLabel: t("settings.twoFactor.startRotate"),
              errorSlot: rotateErrorSlot,
              onVerifiedSubmit: async (payload, clearInputs) => {
                state.rotateData = await apiRotate2faStart(payload);
                clearInputs();
                state.rotateStep = 2;
                renderModal();
              },
            }),
          );
        } else if (state.rotateStep === 2) {
          const rotate = state.rotateData || {};
          const { qrWrap, secretRow } = buildQrAndSecretSection({
            qrSvgDataUri: rotate.qrSvgDataUri,
            secret: rotate.secret,
            onToast: actions?.onToast,
          });
          const confirmInput = el("input", {
            id: "settings-rotate-confirm-code",
            class: "input input-totp",
            type: "text",
            inputmode: "numeric",
            autocomplete: "one-time-code",
            maxlength: "8",
            placeholder: t("setup.totp.codePlaceholder"),
          });
          const cancelBtn = el("button", {
            type: "button",
            class: "btn btn-secondary",
            text: t("common.cancel"),
            onClick: () => {
              state.rotateStep = 1;
              state.rotateData = null;
              renderModal();
            },
          });
          const confirmBtn = el("button", {
            type: "submit",
            class: "btn btn-primary",
            text: t("settings.twoFactor.confirmRotate"),
          });

          const confirmForm = el(
            "form",
            {
              class: "auth-form",
              onSubmit: async (e) => {
                e.preventDefault();
                if (state.busy) return;
                const totpCode = confirmInput.value.replace(/\s+/g, "");
                if (!/^\d{6}$/.test(totpCode)) {
                  showSlotError(rotateErrorSlot, t("error.validation"));
                  return;
                }
                showSlotError(rotateErrorSlot, "");
                state.busy = true;
                confirmBtn.disabled = true;
                confirmBtn.textContent = t("common.loading");
                try {
                  const res = await apiRotate2faConfirm({
                    rotateToken: rotate.rotateToken,
                    totpCode,
                  });
                  state.rotateBackupCodes = Array.isArray(res.backupCodes)
                    ? res.backupCodes
                    : [];
                  state.rotateData = null;
                  state.rotateStep = 3;
                  actions?.onToast?.(t("settings.twoFactor.rotateSuccess"), "success");
                  renderModal();
                } catch (err) {
                  showSlotError(rotateErrorSlot, formatApiError(err));
                } finally {
                  state.busy = false;
                  confirmBtn.disabled = false;
                  confirmBtn.textContent = t("settings.twoFactor.confirmRotate");
                }
              },
            },
            qrWrap,
            secretRow,
            el(
              "div",
              { class: "field" },
              el("label", {
                class: "field-label",
                for: "settings-rotate-confirm-code",
                text: t("setup.totp.codeLabel"),
              }),
              confirmInput,
            ),
            rotateErrorSlot,
            el("div", { class: "action-row" }, cancelBtn, confirmBtn),
          );
          rotateSection.appendChild(confirmForm);
        } else {
          rotateSection.appendChild(
            buildBackupCodesDisplay({
              codes: state.rotateBackupCodes,
              title: t("setup.backupCodes.title"),
              description: t("settings.twoFactor.rotateSuccess"),
              onToast: actions?.onToast,
            }),
          );
          rotateSection.appendChild(
            el(
              "div",
              { class: "action-row" },
              el("button", {
                type: "button",
                class: "btn btn-secondary btn-sm",
                text: t("common.ok"),
                onClick: () => {
                  state.rotateStep = 1;
                  state.rotateBackupCodes = [];
                  renderModal();
                },
              }),
            ),
          );
        }

        body.appendChild(rotateSection);

        // 3. Regenerate 8 Backup Codes
        const regenSection = el("section", { class: "settings-section" });
        regenSection.appendChild(
          el("h3", {
            class: "settings-section-title",
            text: t("settings.twoFactor.regenTitle"),
          }),
        );
        regenSection.appendChild(
          el("p", {
            class: "field-hint",
            text: t("settings.twoFactor.regenDescription"),
          }),
        );

        if (state.regenBackupCodes.length > 0) {
          regenSection.appendChild(
            buildBackupCodesDisplay({
              codes: state.regenBackupCodes,
              title: t("settings.twoFactor.regenTitle"),
              description: t("settings.twoFactor.regenSuccess"),
              onToast: actions?.onToast,
            }),
          );
          regenSection.appendChild(
            el(
              "div",
              { class: "action-row" },
              el("button", {
                type: "button",
                class: "btn btn-secondary btn-sm",
                text: t("common.ok"),
                onClick: () => {
                  state.regenBackupCodes = [];
                  renderModal();
                },
              }),
            ),
          );
        } else {
          const regenErrorSlot = buildErrorSlot();
          regenSection.appendChild(
            buildAuthVerificationForm({
              passId: "settings-regen-passphrase",
              codeId: "settings-regen-code",
              useBackupKey: "regenUseBackup",
              submitLabel: t("settings.twoFactor.regenButton"),
              errorSlot: regenErrorSlot,
              onVerifiedSubmit: async (payload, clearInputs) => {
                const res = await apiRegenerateBackupCodes(payload);
                clearInputs();
                state.regenBackupCodes = Array.isArray(res.backupCodes)
                  ? res.backupCodes
                  : [];
                actions?.onToast?.(t("settings.twoFactor.regenSuccess"), "success");
                renderModal();
              },
            }),
          );
        }

        body.appendChild(regenSection);
      }

      function renderBackupTab(body) {
        // 1. Encrypted .vault.json Export
        const exportErrorSlot = buildErrorSlot();
        const exportBackupBtn = el(
          "button",
          {
            type: "button",
            class: "btn btn-primary",
            onClick: async () => {
              if (state.busy) return;
              state.busy = true;
              exportBackupBtn.disabled = true;
              showSlotError(exportErrorSlot, "");
              try {
                const bundle = await apiVaultBundle();
                const archive = {
                  formatVersion: 1,
                  exportedAt: new Date().toISOString(),
                  kdfParams: bundle.kdfParams,
                  wrappedVaultKeyPassphrase: bundle.wrappedVaultKeyPassphrase,
                  items: Array.isArray(bundle.items)
                    ? bundle.items.map((item) => ({
                        id: item.id,
                        kind: item.kind,
                        revision: item.revision,
                        payload: item.payload,
                      }))
                    : [],
                };
                downloadFile(
                  `personal-vault-backup-${getDateStamp()}.vault.json`,
                  JSON.stringify(archive, null, 2),
                  "application/json;charset=utf-8",
                );
                actions?.onToast?.(t("toast.backupExported"), "success");
              } catch (err) {
                showSlotError(exportErrorSlot, formatApiError(err));
              } finally {
                state.busy = false;
                exportBackupBtn.disabled = false;
              }
            },
          },
          createIcon("download", "icon-sm"),
          el("span", { text: t("backup.exportBtn") }),
        );

        body.appendChild(
          el(
            "section",
            { class: "settings-section" },
            el("h3", { class: "settings-section-title", text: t("settings.section.backup") }),
            el("p", { class: "field-hint", text: t("backup.exportDesc") }),
            exportErrorSlot,
            el("div", { class: "action-row" }, exportBackupBtn),
          ),
        );

        // 2. Smart .vault.json Import
        const importErrorSlot = buildErrorSlot();
        const fileInput = el("input", {
          id: "settings-import-file",
          type: "file",
          accept: ".json,.vault.json,application/json",
          class: "sr-only",
        });
        const fileNameSpan = el("span", {
          class: "file-picker-name",
          text: state.importFileName || t("restore.filePlaceholder"),
        });
        const chooseFileBtn = el(
          "button",
          {
            type: "button",
            class: "btn btn-secondary btn-sm",
            onClick: () => fileInput.click(),
          },
          createIcon("upload", "icon-sm"),
          el("span", { text: t("backup.importBtn") }),
        );

        fileInput.addEventListener("change", async () => {
          const file = fileInput.files?.[0];
          if (!file) return;
          try {
            const rawText = await file.text();
            const parsed = validateBackupArchive(JSON.parse(rawText));
            const sameVault = await testItemsWithActiveVaultKey(parsed.items);
            state.importBackup = parsed;
            state.importFileName = file.name;
            state.importSameVault = sameVault;
            state.importKeyType = "passphrase";
            renderModal();
          } catch {
            state.importBackup = null;
            state.importFileName = "";
            fileNameSpan.textContent = t("restore.filePlaceholder");
            showSlotError(importErrorSlot, t("restore.invalidFile"));
          }
        });

        const importSection = el(
          "section",
          { class: "settings-section" },
          el("h3", { class: "settings-section-title", text: t("backup.importBtn") }),
          el("p", { class: "field-hint", text: t("backup.importDesc") }),
          el("div", { class: "file-picker" }, fileNameSpan, chooseFileBtn, fileInput),
          importErrorSlot,
        );

        if (state.importBackup) {
          const backup = state.importBackup;
          const confirmChildren = [
            buildAlert(
              "warning",
              t("backup.importConfirm", { count: backup.items.length }),
              "alert",
            ),
          ];

          let backupPassField = null;
          let backupRecoveryInput = null;

          if (!state.importSameVault) {
            if (backup.wrappedVaultKeyRecovery) {
              const keySwitch = el(
                "div",
                { class: "segmented" },
                el("button", {
                  type: "button",
                  class:
                    state.importKeyType === "passphrase"
                      ? "segmented-btn active"
                      : "segmented-btn",
                  text: t("restore.keyType.passphrase"),
                  onClick: () => {
                    state.importKeyType = "passphrase";
                    renderModal();
                  },
                }),
                el("button", {
                  type: "button",
                  class:
                    state.importKeyType === "recovery"
                      ? "segmented-btn active"
                      : "segmented-btn",
                  text: t("restore.keyType.recovery"),
                  onClick: () => {
                    state.importKeyType = "recovery";
                    renderModal();
                  },
                }),
              );
              confirmChildren.push(keySwitch);
            }

            if (state.importKeyType === "recovery" && backup.wrappedVaultKeyRecovery) {
              backupRecoveryInput = el("input", {
                id: "settings-import-recovery-key",
                class: "input input-mono",
                type: "text",
                autocomplete: "off",
                placeholder: t("recover.recoveryKeyPlaceholder"),
              });
              confirmChildren.push(
                el(
                  "div",
                  { class: "field" },
                  el("label", {
                    class: "field-label",
                    for: "settings-import-recovery-key",
                    text: t("restore.recoveryKeyLabel"),
                  }),
                  backupRecoveryInput,
                ),
              );
            } else {
              backupPassField = buildPassphraseField({
                id: "settings-import-backup-pass",
                label: t("backup.importPassphrasePrompt"),
                placeholder: t("login.passphrasePlaceholder"),
                autocomplete: "off",
              });
              confirmChildren.push(backupPassField.field);
            }
          }

          const currentAuthPassField = buildPassphraseField({
            id: "settings-import-current-pass",
            label: t("settings.passphrase.current"),
            placeholder: t("login.passphrasePlaceholder"),
            autocomplete: "current-password",
          });
          confirmChildren.push(currentAuthPassField.field);

          const cancelImportBtn = el("button", {
            type: "button",
            class: "btn btn-secondary",
            text: t("common.cancel"),
            onClick: () => {
              state.importBackup = null;
              state.importFileName = "";
              renderModal();
            },
          });

          const submitImportBtn = el("button", {
            type: "submit",
            class: "btn btn-danger-solid",
            text: t("common.confirm"),
          });

          const importForm = el(
            "form",
            {
              class: "auth-form",
              onSubmit: async (e) => {
                e.preventDefault();
                if (state.busy || !store.vaultKey) return;
                const currentPass = currentAuthPassField.input.value;
                if (!currentPass) {
                  showSlotError(importErrorSlot, t("error.validation"));
                  return;
                }

                showSlotError(importErrorSlot, "");
                state.busy = true;
                submitImportBtn.disabled = true;
                submitImportBtn.textContent = t("common.loading");

                try {
                  let itemsToImport = backup.items;

                  if (!state.importSameVault) {
                    let backupVaultKey;
                    if (
                      state.importKeyType === "recovery" &&
                      backup.wrappedVaultKeyRecovery
                    ) {
                      const recKeyRaw = backupRecoveryInput.value;
                      let recKeys;
                      try {
                        recKeys = await deriveRecoveryKeys(recKeyRaw);
                      } catch {
                        showSlotError(importErrorSlot, t("error.invalidRecoveryKey"));
                        return;
                      }
                      try {
                        backupVaultKey = await unwrapVaultKey(
                          backup.wrappedVaultKeyRecovery,
                          recKeys.recoveryKek,
                        );
                      } catch {
                        showSlotError(importErrorSlot, t("error.invalidRecoveryKey"));
                        return;
                      }
                    } else {
                      const backupPass = backupPassField.input.value;
                      if (!backupPass) {
                        showSlotError(importErrorSlot, t("error.validation"));
                        return;
                      }
                      const { kek: backupKek } = await derivePassphraseKeys(
                        backupPass,
                        backup.kdfParams,
                      );
                      try {
                        backupVaultKey = await unwrapVaultKey(
                          backup.wrappedVaultKeyPassphrase,
                          backupKek,
                        );
                      } catch {
                        showSlotError(importErrorSlot, t("error.wrongPassphrase"));
                        return;
                      }
                    }

                    const reencrypted = [];
                    for (const item of backup.items) {
                      let plaintext;
                      try {
                        plaintext = await decryptItem(
                          backupVaultKey,
                          item.kind,
                          item.id,
                          item.payload,
                        );
                      } catch {
                        showSlotError(importErrorSlot, t("error.decryptFailed"));
                        return;
                      }
                      const newPayload = await encryptItem(
                        store.vaultKey,
                        item.kind,
                        item.id,
                        plaintext,
                      );
                      reencrypted.push({
                        id: item.id,
                        kind: item.kind,
                        revision: item.revision,
                        payload: newPayload,
                      });
                    }
                    itemsToImport = reencrypted;
                  }

                  const { kdfParams: activeKdf } = await apiAuthParams();
                  const { authKey: currentAuthKey } = await derivePassphraseKeys(
                    currentPass,
                    activeKdf,
                  );

                  const res = await apiBackupImport({
                    authKey: currentAuthKey,
                    items: itemsToImport,
                  });

                  currentAuthPassField.input.value = "";
                  if (backupPassField) backupPassField.input.value = "";
                  if (backupRecoveryInput) backupRecoveryInput.value = "";

                  state.importBackup = null;
                  state.importFileName = "";
                  await actions?.onReloadVault?.();
                  actions?.onToast?.(
                    t("backup.importSuccess", {
                      count: res?.importedCount ?? itemsToImport.length,
                    }),
                    "success",
                  );
                  close();
                } catch (err) {
                  showSlotError(
                    importErrorSlot,
                    formatApiError(err, "error.generic", "error.wrongPassphrase"),
                  );
                } finally {
                  state.busy = false;
                  submitImportBtn.disabled = false;
                  submitImportBtn.textContent = t("common.confirm");
                }
              },
            },
            ...confirmChildren,
            el("div", { class: "action-row" }, cancelImportBtn, submitImportBtn),
          );
          importSection.appendChild(importForm);
        }

        body.appendChild(importSection);

        // 3. Decrypted Markdown Export (secrets redacted by default)
        const includeCheckbox = el("input", {
          id: "settings-export-include-secrets",
          type: "checkbox",
          checked: state.includeSecretsInExport,
          onChange: (e) => {
            state.includeSecretsInExport = Boolean(e.target.checked);
            state.confirmPlaintextExport = false;
            renderModal();
          },
        });

        const performMarkdownDownload = (includeSecrets) => {
          const notes = getSortedActiveNotesForExport();
          const combined = notes
            .map((note) => exportNoteMarkdown(note, { includeSecrets }))
            .join("\n---\n\n");
          downloadFile(
            `personal-vault-export-${getDateStamp()}.md`,
            combined || `# ${t("app.title")}\n`,
            "text/markdown;charset=utf-8",
          );
          state.confirmPlaintextExport = false;
          actions?.onToast?.(t("toast.markdownExported"), "success");
        };

        const exportMdBtn = el(
          "button",
          {
            type: "button",
            class: state.includeSecretsInExport ? "btn btn-danger" : "btn btn-secondary",
            onClick: () => {
              if (state.includeSecretsInExport && !state.confirmPlaintextExport) {
                state.confirmPlaintextExport = true;
                renderModal();
                return;
              }
              performMarkdownDownload(state.includeSecretsInExport);
              renderModal();
            },
          },
          createIcon("download", "icon-sm"),
          el("span", { text: t("export.markdownBtn") }),
        );

        const mdChildren = [
          el("h3", { class: "settings-section-title", text: t("settings.section.export") }),
          el("p", { class: "field-hint", text: t("export.markdownDesc") }),
          el(
            "label",
            { class: "checkbox-row", for: "settings-export-include-secrets" },
            includeCheckbox,
            el("span", { text: t("export.includeSecretsCheckbox") }),
          ),
        ];

        if (state.includeSecretsInExport) {
          mdChildren.push(buildAlert("warning", t("export.includeSecretsWarning"), "alert"));
        }

        if (state.confirmPlaintextExport) {
          mdChildren.push(
            el(
              "div",
              { class: "action-row" },
              el("button", {
                type: "button",
                class: "btn btn-secondary btn-sm",
                text: t("common.cancel"),
                onClick: () => {
                  state.confirmPlaintextExport = false;
                  renderModal();
                },
              }),
              el("button", {
                type: "button",
                class: "btn btn-danger-solid btn-sm",
                text: t("common.confirm"),
                onClick: () => {
                  performMarkdownDownload(true);
                  renderModal();
                },
              }),
            ),
          );
        } else {
          mdChildren.push(el("div", { class: "action-row" }, exportMdBtn));
        }

        body.appendChild(el("section", { class: "settings-section" }, ...mdChildren));
      }

      renderModal();
      return null;
    },
  });
}
