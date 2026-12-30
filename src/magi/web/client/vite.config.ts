import { fileURLToPath, URL } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vite'

// The client is served at /app by magi-web; in development the API and the login page (the session cookie is scoped
// to the dev server's port, so one signs in through it) are proxied to a running magi-web.
const api = process.env.MAGI_API ?? 'http://127.0.0.1:8781'
const proxy = { target: api, changeOrigin: false }

export default defineConfig({
  base: '/app/',
  plugins: [vue(), tailwindcss()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  build: {
    // magi-web's CSP allows only same-origin script, style and font: no inline module-preload polyfill, and no asset
    // inlined as a data: URL (a font would be refused). A font keeps its own name under fonts/, which the server also
    // serves to the sign-in page (/static/fonts); every other asset is named by its hash.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    rolldownOptions: {
      output: {
        assetFileNames: (asset) =>
          asset.names.some((n) => n.endsWith('.woff2')) ? 'fonts/[name][extname]' : 'assets/[name]-[hash][extname]',
      },
    },
  },
  server: {
    proxy: { '/api': { ...proxy, ws: true }, '/login': proxy, '/logout': proxy, '/static': proxy },
  },
})
