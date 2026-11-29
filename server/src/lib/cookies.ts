import type { CookieOptions, Response } from 'express';
import { config } from '../config/env.js';

const base: CookieOptions = {
  httpOnly: true,            // not readable by JavaScript → XSS can't steal it
  secure: config.COOKIE_SECURE,
  sameSite: 'strict',        // never sent on cross-site requests → first CSRF layer
  path: '/',
};

export function setCookie(res: Response, name: string, value: string, maxAgeMs: number): void {
  res.cookie(name, value, { ...base, maxAge: maxAgeMs });
}

export function clearCookie(res: Response, name: string): void {
  res.clearCookie(name, base);
}
