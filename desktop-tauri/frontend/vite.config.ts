import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Copy of original/vite.config.ts (ADR-007: React UI hosted unchanged),
// plus: the api.ts wasm module is inlined as a data URL so the shim can
// initSync() it and keep api.ts's synchronous BASE/token exports.
// assetsInlineLimit must exceed the ~523 KiB api_rs_bg.wasm; font files
// are larger than Vite's 4 KiB default too and stay external files.
export default defineConfig({
  plugins: [react()],
  assetsInclude: ['**/*.wasm'],
  base: './',
  build: { outDir: 'dist', assetsInlineLimit: (filePath) => filePath.endsWith('.wasm') },
  server: { host: '127.0.0.1', port: 5173, proxy: { '/admin': 'http://127.0.0.1:4317', '/v1': 'http://127.0.0.1:4317' } },
});
