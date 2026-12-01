import { OverlayHost } from '@ui-sdk/react/overlays'
import { Backdrop } from './components/Backdrop'
import { ContextBar } from './components/ContextBar'
import { RevealDialog } from './components/RevealDialog'
import { SharesProvider } from './components/SharesProvider'
import { Sidebar } from './components/Sidebar'
import { LockIcon } from './icons'
import { VaultProvider, useVault } from './vault'
import { ActivityView } from './views/ActivityView'
import { GeneratorView } from './views/GeneratorView'
import { SecretsView } from './views/SecretsView'
import { SharesView } from './views/SharesView'
import { TransferView } from './views/TransferView'
import { VaultView } from './views/VaultView'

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
          {view === 'secrets' && <SecretsView />}
          {view === 'shares' && <SharesView />}
          {view === 'transfer' && <TransferView />}
          {view === 'activity' && <ActivityView />}
          {view === 'generate' && <GeneratorView />}
          {view === 'vault' && <VaultView />}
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
