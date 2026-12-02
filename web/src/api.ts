/**
 * Thin fetch wrapper. The session lives in an HttpOnly cookie the page can't read;
 * the CSRF token is held in memory only (never localStorage) and sent as a header.
 * The UI hides things by role for convenience only — the server enforces everything.
 */

export type Role = 'EMPLOYEE' | 'HR' | 'SECURITY_ADMIN' | 'OWNER';
export interface SessionUser { id: string; role: Role; employeeCode: string; email: string }

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: { path: string; message: string }[]) {
    super(message);
  }
}

let csrfToken: string | null = null;
export const setCsrf = (t: string | null) => { csrfToken = t; };

let onUnauthorized: (() => void) | null = null;
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn; };

export async function api<T = unknown>(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrfToken && method !== 'GET') headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(`/api/v1${path}`, {
    method, headers, credentials: 'same-origin', body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/') && !path.startsWith('/enrollment')) onUnauthorized?.();
    const detail = Array.isArray(data.details) ? data.details : undefined;
    const msg = detail?.length ? `${data.message} ${detail.map((d: { path: string; message: string }) => `${d.path}: ${d.message}`).join('; ')}` : data.message;
    throw new ApiError(res.status, data.error ?? 'ERROR', msg ?? `Request failed (${res.status})`, detail);
  }
  return data as T;
}

export const get = <T>(p: string) => api<T>('GET', p);
export const post = <T>(p: string, b: unknown = {}) => api<T>('POST', p, b);
export const patch = <T>(p: string, b: unknown) => api<T>('PATCH', p, b);
export const del = <T>(p: string, b?: unknown) => api<T>('DELETE', p, b);

export const fmt = (d: string | null | undefined) => (d ? new Date(d).toLocaleString() : '—');
export const errMsg = (e: unknown) => (e instanceof Error ? e.message : 'Unexpected error');
