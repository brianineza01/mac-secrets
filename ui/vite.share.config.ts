import { rename } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'oneshot-index',
      async writeBundle({ dir }) {
        await rename(join(dir!, 'share.html'), join(dir!, 'index.html'))
      },
    },
  ],
  base: '/',
  build: {
    outDir: '../internal/oneshot/page',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      input: fileURLToPath(new URL('./share.html', import.meta.url)),
    },
  },
})
