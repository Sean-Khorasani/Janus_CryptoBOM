import { errorMessage } from "./apiError";

export const STEP_UP_REQUIRED_CODE = "step_up_required";

// isStepUpRequiredResponse reports whether a 403 response carries the
// step_up_required code without consuming the original response body.
export async function isStepUpRequiredResponse(response: Response): Promise<boolean> {
  if (response.status !== 403) return false;
  try {
    const body = await response.clone().json() as { code?: string };
    return body?.code === STEP_UP_REQUIRED_CODE;
  } catch {
    return false;
  }
}

// requestStepUpToken verifies the local user's password + TOTP code and returns
// a short-lived step-up token for the X-Janus-Step-Up header.
export async function requestStepUpToken(password: string, code: string): Promise<{ token: string; expiresAt?: string }> {
  const session = localStorage.getItem("janus_token");
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (session) headers.Authorization = `Bearer ${session}`;
  const response = await fetch("/api/auth/step-up", {
    method: "POST",
    headers,
    body: JSON.stringify({ password, code })
  });
  if (!response.ok) throw new Error(await errorMessage(response));
  const data = await response.json() as { step_up_token?: string; expires_at?: string };
  if (!data.step_up_token) throw new Error("Step-up response did not include a token");
  return { token: data.step_up_token, expiresAt: data.expires_at };
}
