import { z, ZodError } from 'zod';

export class AppError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
  }
}

export const unauthorized = (msg = 'Authentication required.') => new AppError(401, 'UNAUTHORIZED', msg);
export const forbidden = (msg = 'You do not have permission to perform this action.') =>
  new AppError(403, 'FORBIDDEN', msg);
/** Used for "doesn't exist" AND "exists but isn't yours" so ownership is never revealed. */
export const notFound = () => new AppError(404, 'NOT_FOUND', 'Resource not found.');
export const badRequest = (msg: string, details?: unknown) => new AppError(400, 'BAD_REQUEST', msg, details);
export const conflict = (msg: string) => new AppError(409, 'CONFLICT', msg);

/** Validate untrusted input; throws a 400 listing field problems (never echoing values). */
export function parse<T extends z.ZodTypeAny>(schema: T, data: unknown): z.infer<T> {
  try {
    return schema.parse(data);
  } catch (e) {
    if (e instanceof ZodError) {
      throw new AppError(400, 'VALIDATION_ERROR', 'Request validation failed.',
        e.issues.map((i) => ({ path: i.path.join('.'), message: i.message })));
    }
    throw e;
  }
}

export const uuidParam = z.string().uuid();

/** Parse a route :id; malformed ids are reported as 404 just like foreign ids. */
export function parseId(value: unknown): string {
  const r = uuidParam.safeParse(value);
  if (!r.success) throw notFound();
  return r.data;
}
