import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The Go binary embeds the build output (internal/web/dist) and serves it
// under a strict CSP, so nothing may be inlined into index.html.
export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 800,
    modulePreload: { polyfill: false },
    // index.html is the loopback admin UI; public.html is the page the public
    // listener (mac-secrets serve) renders for /r/ and /s/ routes.
    rollupOptions: {
      input: { index: 'index.html', public: 'public.html' },
    },
  },
})
