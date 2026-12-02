import { ActivityIcon, DiceIcon, FingerprintIcon, KeyIcon, LinkIcon, ShieldIcon, TransferIcon } from '../icons'
import { useShares } from '../shares'
import { useVault, type View } from '../vault'

const NAV: { view: View; label: string; icon: React.ReactNode }[] = [
  { view: 'secrets', label: 'Secrets', icon: <KeyIcon /> },
  { view: 'shares', label: 'Shares', icon: <LinkIcon /> },
  { view: 'transfer', label: 'Import & export', icon: <TransferIcon /> },
  { view: 'activity', label: 'Activity', icon: <ActivityIcon /> },
  { view: 'generate', label: 'Generator', icon: <DiceIcon /> },
  { view: 'vault', label: 'Vault', icon: <ShieldIcon /> },
]

export function Sidebar() {
  const { status, view, hrefFor } = useVault()
  const { shares } = useShares()
  const liveCount = shares.filter((share) => share.state === 'live').length

  return (
    <aside className="sidebar">
      <nav aria-label="Workspace" className="nav">
        {NAV.map((item) => (
          <a key={item.view} className="nav-item" href={hrefFor({ view: item.view })} aria-current={view === item.view ? 'page' : undefined}
            aria-description={item.view === 'shares' && liveCount > 0 ? `${liveCount} live` : undefined}>
            {item.icon}
            <span>{item.label}</span>
            {item.view === 'shares' && liveCount > 0 && (
              <span className="count nav-count" title={`${liveCount} live shares`} aria-hidden="true">{liveCount}</span>
            )}
          </a>
        ))}
      </nav>

      <footer className="sidebar-foot">
        <FingerprintIcon />
        <div>
          <strong>{status?.auth.Available ? `${status.auth.Biometry || 'Mac password'} protected` : 'Authentication unavailable'}</strong>
          <span>127.0.0.1 only · idle shutdown</span>
        </div>
      </footer>
    </aside>
  )
}
