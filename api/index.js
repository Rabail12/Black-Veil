// Vercel serverless function: every /api/* request is routed here (see vercel.json).
// The real code lives in server/; this file only re-exports the compiled handler.
export { default } from '../server/dist/vercel.js';
