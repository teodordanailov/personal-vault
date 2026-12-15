/**
 * Same-origin REST API client for the vault backend.
 */

export class ApiError extends Error {
  /**
   * @param {number} status HTTP status code (0 for network errors)
   * @param {string} detail Human-readable error message
   * @param {object|null} data Parsed response metadata (e.g., currentRevision, retryAfter)
   */
  constructor(status, detail, data = null) {
    super(detail || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail || `HTTP ${status}`;
    this.data = data;
    this.currentRevision =
      data && typeof data.currentRevision === "number" ? data.currentRevision : null;
    this.retryAfter =
      data && typeof data.retryAfter === "number" ? data.retryAfter : null;
  }
}

function extractDetail(data, fallbackText) {
  if (data && typeof data.detail === "string" && data.detail.trim()) {
    return data.detail;
  }
  if (data && Array.isArray(data.detail)) {
    const messages = data.detail
      .map((entry) => (entry && typeof entry.msg === "string" ? entry.msg : ""))
      .filter(Boolean);
    if (messages.length > 0) {
      return messages.join("; ");
    }
    return "Validation error";
  }
  return fallbackText;
}

async function request(path, options = {}) {
  const { method = "GET", body, signal } = options;
  const headers = {
    Accept: "application/json",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch (err) {
    throw new ApiError(0, err?.message || "Network error", null);
  }

  let parsed = null;
  const rawText = await response.text();
  if (rawText) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    const retryHeader = response.headers?.get?.("Retry-After");
    let errorData = parsed && typeof parsed === "object" ? { ...parsed } : null;
    if (retryHeader != null) {
      const parsedRetry = Number.parseInt(retryHeader, 10);
      if (Number.isFinite(parsedRetry) && parsedRetry > 0) {
        errorData = { ...(errorData || {}), retryAfter: parsedRetry };
      }
    }
    const detail = extractDetail(
      parsed,
      response.statusText || `Request failed (${response.status})`,
    );
    throw new ApiError(response.status, detail, errorData);
  }

  return parsed;
}

export async function apiStatus() {
  return request("/api/status");
}

export async function apiSetupTotpPreview() {
  return request("/api/setup/totp-preview", { method: "POST" });
}

export async function apiSetup(body) {
  return request("/api/setup", { method: "POST", body });
}

export async function apiSetupRestore(body) {
  return request("/api/setup/restore", { method: "POST", body });
}

export async function apiAuthParams() {
  return request("/api/auth/params");
}

export async function apiLogin(body) {
  return request("/api/auth/login", { method: "POST", body });
}

export async function apiLogout() {
  return request("/api/auth/logout", { method: "POST" });
}

export async function apiRecoverVerify(body) {
  return request("/api/auth/recover/verify", { method: "POST", body });
}

export async function apiRecoverComplete(body) {
  return request("/api/auth/recover/complete", { method: "POST", body });
}

export async function apiVaultBundle() {
  return request("/api/vault/bundle");
}

export async function apiPutItem(id, body) {
  return request(`/api/vault/items/${encodeURIComponent(id)}`, {
    method: "PUT",
    body,
  });
}

export async function apiDeleteItem(id) {
  return request(`/api/vault/items/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function apiChangePassphrase(body) {
  return request("/api/vault/passphrase", { method: "POST", body });
}

export async function apiRotate2faStart(body) {
  return request("/api/vault/2fa/rotate/start", { method: "POST", body });
}

export async function apiRotate2faConfirm(body) {
  return request("/api/vault/2fa/rotate/confirm", { method: "POST", body });
}

export async function apiRegenerateBackupCodes(body) {
  return request("/api/vault/2fa/backup-codes", { method: "POST", body });
}

export async function apiBackupImport(body) {
  return request("/api/vault/backup/import", { method: "POST", body });
}
