import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In development the SPA and API share one origin (localhost:5173) via this proxy,
// so cookies stay first-party and SameSite=Strict works exactly as in production.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    host: 'localhost',
    proxy: { '/api': { target: 'http://localhost:4000', changeOrigin: false } },
  },
  build: { sourcemap: false },
});
