import type { Role } from '../db/types.js';

export interface AuthContext {
  sessionId: string;
  userId: string;
  role: Role;
  employeeCode: string;
  email: string;
  csrfToken: string;
  reauthAt: Date | null;
  absExpiresAt: Date;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      requestId: string;
      auth?: AuthContext;
    }
  }
}

export {};
