import { Button } from '@ui-sdk/react/button'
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

// Shown only when the browser refuses to close the tab; nothing from the vault stays on screen.
function Ended({ reason }: { reason: 'stopped' | 'inactive' }) {
  if (reason === 'inactive') {
    return (
      <div className="splash" role="status">
        <span className="brand-mark large"><LockIcon /></span>
        <strong>This page closed after a period of inactivity</strong>
        <p>Its contents were cleared. Close this tab, or open the vault again.</p>
        <Button onClick={() => window.location.reload()}>Open again</Button>
      </div>
    )
  }
  return (
    <div className="splash" role="status">
      <span className="brand-mark large"><LockIcon /></span>
      <strong>This session has ended</strong>
      <p>The mac-secrets UI stopped. Close this tab, or run <code>mac-secrets ui</code> for a new session.</p>
    </div>
  )
}

function Root() {
  const { ended } = useVault()
  return (
    <>
      <Backdrop />
      {ended ? <Ended reason={ended} /> : <><Shell /><OverlayHost /></>}
    </>
  )
}

export function App() {
  return (
    <VaultProvider>
      <Root />
    </VaultProvider>
  )
}
