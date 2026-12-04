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
    rolldownOptions: {
      // Content blockers match "share" in asset URLs, so lazy view chunks avoid the word too.
      output: { chunkFileNames: (chunk) => `assets/${chunk.name.replace(/share/gi, 'link')}-[hash].js` },
    },
  },
})
