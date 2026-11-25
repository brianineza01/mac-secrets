import '@ui-sdk/core/web.css'
import '../styles.css'
import './public.css'
import { StrictMode, lazy, Suspense, type ComponentType } from 'react'
import { createRoot } from 'react-dom/client'

// The public listener (`mac-secrets serve`) renders this page for every
// browser route it owns. Each feature owns one path prefix and one folder:
//   /r/...  remote access with passkeys   -> ./remote
//   /s/...  share-link recipients         -> ./share
const routes: [prefix: string, page: () => Promise<{ default: ComponentType }>][] = [
  ['/r', () => import('./remote/RemoteApp')],
  ['/s/', () => import('./share/ShareApp')],
]

function NotFound() {
  return (
    <main className="public-shell">
      <p>This link is not valid.</p>
    </main>
  )
}

const path = location.pathname
const match = routes.find(([prefix]) => path === prefix || path.startsWith(prefix.endsWith('/') ? prefix : prefix + '/'))
const Page = match ? lazy(match[1]) : NotFound

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Suspense fallback={null}>
      <Page />
    </Suspense>
  </StrictMode>,
)
