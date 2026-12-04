import { readFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { transformWithOxc } from 'vite'

const EXTENSIONS = ['.ts', '.tsx', '/index.ts', '/index.tsx']

// Source files import each other without extensions, the way Vite resolves them.
export async function resolve(specifier, context, next) {
  if (specifier.startsWith('.') && context.parentURL?.startsWith('file:') && !/\.[a-z]+$/.test(specifier)) {
    const base = fileURLToPath(new URL(specifier, context.parentURL))
    for (const extension of EXTENSIONS) {
      if (existsSync(base + extension)) return next(pathToFileURL(base + extension).href, context)
    }
  }
  return next(specifier, context)
}

export async function load(url, context, next) {
  if (!url.endsWith('.tsx')) return next(url, context)
  const path = fileURLToPath(url)
  const { code } = await transformWithOxc(await readFile(path, 'utf8'), path, { jsx: { runtime: 'automatic' } })
  return { format: 'module', source: code, shortCircuit: true }
}
