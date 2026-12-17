import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => ({
  // Versão do GitHub Pages: o site fica em /<repositório>/ e usa dados salvos em vez da API.
  base: mode === 'pages' ? '/detect-dos-attacks-with-llama/' : '/',
  plugins: [react()],
  server: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
    // A API fica em outra porta; o proxy dispensa configurar CORS.
    proxy: { '/api': 'http://localhost:5080' },
  },
}))
