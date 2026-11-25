import { OverlayHost } from '@ui-sdk/react/overlays'
import { RevealDialog } from './components/RevealDialog'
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
    <div className="app">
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
  )
}

export function App() {
  return (
    <VaultProvider>
      <Shell />
      <OverlayHost />
    </VaultProvider>
  )
}
