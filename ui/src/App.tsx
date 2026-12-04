import { OverlayHost } from '@ui-sdk/react/overlays'
import { lazy, Suspense } from 'react'
import { Backdrop } from './components/Backdrop'
import { ContextBar } from './components/ContextBar'
import { RevealDialog } from './components/RevealDialog'
import { SharesProvider } from './components/SharesProvider'
import { Sidebar } from './components/Sidebar'
import { LockIcon } from './icons'
import { VaultProvider, useVault } from './vault'
import { SecretsView } from './views/SecretsView'

const lazyView = <K extends string>(load: () => Promise<Record<K, React.ComponentType>>, name: K) =>
  lazy(async () => ({ default: (await load())[name] }))

const ActivityView = lazyView(() => import('./views/ActivityView'), 'ActivityView')
const GeneratorView = lazyView(() => import('./views/GeneratorView'), 'GeneratorView')
const SharesView = lazyView(() => import('./views/SharesView'), 'SharesView')
const TransferView = lazyView(() => import('./views/TransferView'), 'TransferView')
const VaultView = lazyView(() => import('./views/VaultView'), 'VaultView')

function Shell() {
  const { ready, fatal, view } = useVault()

  if (!ready || fatal) {
    return (
      <div className="splash">
        <span className="brand-mark large"><LockIcon /></span>
        <strong>{fatal ? 'Could not open the vault' : 'Opening vault…'}</strong>
        {fatal && <p>{fatal}. If the login link was already used, restart <code>mac-secrets ui</code> for a new one.</p>}
      </div>
    )
  }

  return (
    <SharesProvider>
      <div className="app">
        <ContextBar />
        <Sidebar />
        <main className="main">
          <Suspense fallback={null}>
            {view === 'secrets' && <SecretsView />}
            {view === 'shares' && <SharesView />}
            {view === 'transfer' && <TransferView />}
            {view === 'activity' && <ActivityView />}
            {view === 'generate' && <GeneratorView />}
            {view === 'vault' && <VaultView />}
          </Suspense>
        </main>
        <RevealDialog />
      </div>
    </SharesProvider>
  )
}

export function App() {
  return (
    <VaultProvider>
      <Backdrop />
      <Shell />
      <OverlayHost />
    </VaultProvider>
  )
}
