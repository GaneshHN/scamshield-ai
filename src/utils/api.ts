/**
 * Safe API JSON parsing helper preventing cryptic SyntaxError messages if the
 * backend or reverse proxy returns an empty body or non-JSON error page.
 */
export async function parseApiJson<T>(
  response: Response,
  fallbackError = "Request failed. Please try again."
): Promise<T> {
  const rawText = await response.text();
  let parsed: unknown = null;
  if (rawText.trim().length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      if (!response.ok) {
        throw new Error(`${fallbackError} (HTTP ${response.status})`);
      }
      throw new Error("Received an unreadable response from the server.");
    }
  }

  if (!response.ok) {
    const errObj =
      parsed && typeof parsed === "object"
        ? (parsed as { error?: unknown })
        : null;
    const msg =
      typeof errObj?.error === "string" && errObj.error.trim()
        ? errObj.error
        : `${fallbackError} (HTTP ${response.status})`;
    throw new Error(msg);
  }

  if (parsed === null) {
    throw new Error("Server returned an empty response.");
  }

  return parsed as T;
}
