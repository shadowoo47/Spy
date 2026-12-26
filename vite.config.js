import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { defineConfig } from 'vite'

// Starts the Python capture backend together with the web server.
function backend(demo) {
  const start = (server) => {
    const venv = resolve(process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python')
    const args = ['-m', 'spy.web', ...(demo ? ['--demo'] : [])]
    const child = spawn(existsSync(venv) ? venv : 'python', args, { stdio: 'inherit' })
    child.on('error', (e) => console.error('Cannot start Python:', e.message))
    server.httpServer?.once('close', () => child.kill())
    process.once('exit', () => child.kill())
  }
  return { name: 'spy-backend', configureServer: start, configurePreviewServer: start }
}

export default defineConfig(({ mode }) => ({
  root: 'web',
  build: { outDir: '../dist', emptyOutDir: true },
  plugins: [backend(mode === 'demo')],
  server: { open: true, proxy: { '/api': { target: 'http://127.0.0.1:8765', changeOrigin: true } } },
}))
