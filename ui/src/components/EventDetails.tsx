import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { agentName, authText, baseName, eventTarget } from '../activity'
import { formatDate, type HistoryEvent } from '../api'
import { ActivityIcon, XIcon } from '../icons'

function Row({ label, children, mono }: { label: string; children: React.ReactNode; mono?: boolean }) {
  if (children === undefined || children === null || children === '') return null
  return (
    <>
      <dt>{label}</dt>
      <dd className={mono ? 'mono' : undefined}>{children}</dd>
    </>
  )
}

function Lineage({ event }: { event: HistoryEvent }) {
  const inv = event.invocation
  if (!inv?.pid) return null
  const agent = agentName(inv)
  const self = inv.executable ? baseName(inv.executable) : 'mac-secrets'
  return (
    <section className="lineage" aria-label="Process lineage">
      <h3>{inv.channel === 'web' ? 'Web server started by' : 'Started by'}</h3>
      <ol>
        <li data-self>
          <span className="pid">{inv.pid}</span>
          <span className="proc">{self}</span>
          <span className="muted">{inv.channel === 'web' ? 'mac-secrets ui' : 'this command'}</span>
        </li>
        {(inv.parents ?? []).map((p) => (
          <li key={p.pid}>
            <span className="pid">{p.pid}</span>
            <span className="proc">
              {baseName(p.path)}
              {agent && baseName(p.path) === agent && <span className="badge warn">agent</span>}
            </span>
            <span className="muted mono path">{p.path}</span>
          </li>
        ))}
      </ol>
    </section>
  )
}

export function EventDetails({ event, onClose }: { event: HistoryEvent | null; onClose: () => void }) {
  const inv = event?.invocation ?? null
  const who = inv ? [inv.user, inv.uid && `(uid ${inv.uid})`, inv.host && `on ${inv.host}`].filter(Boolean).join(' ') : ''
  return (
    <Dialog open={event !== null} onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogBackdrop />
      <DialogContent className="event-dialog">
        <header className="dialog-head">
          <span className={`dialog-icon ${event?.auth === 'denied' ? 'denied' : ''}`}><ActivityIcon /></span>
          <div>
            <DialogTitle>
              {event?.action} <span className="mono">{event && eventTarget(event)}</span>
            </DialogTitle>
            <DialogDescription>{formatDate(event?.at)}</DialogDescription>
          </div>
        </header>
        {event && (
          <div className="event-body">
            <dl className="event-facts">
              <Row label="Auth">{authText(event.auth)}</Row>
              <Row label="Detail">{event.detail}</Row>
              {inv ? (
                <>
                  <Row label="Who">{who}</Row>
                  <Row label="Via">{[inv.channel, inv.command, inv.flags].filter(Boolean).join(' ')}</Row>
                  <Row label="Program" mono>{inv.exec_path}</Row>
                  <Row label="Arguments" mono>{inv.exec_argv?.join(' ')}</Row>
                  <Row label="Input" mono>{inv.input}</Row>
                  <Row label="Output">{inv.output}</Row>
                  <Row label="Directory" mono>{inv.cwd}</Row>
                  <Row label="Terminal" mono>{inv.tty}</Row>
                  <Row label="SSH client" mono>{inv.ssh_client}</Row>
                  <Row label="Endpoint" mono>{inv.endpoint}</Row>
                  <Row label="Browser">{inv.user_agent}</Row>
                  <Row label="Web session" mono>{inv.web_session}</Row>
                  <Row label="Binary" mono>{[inv.executable, inv.version].filter(Boolean).join(' ')}</Row>
                </>
              ) : (
                <Row label="Context">Not recorded. This event predates activity context.</Row>
              )}
            </dl>
            <Lineage event={event} />
          </div>
        )}
        <DialogClose className="dialog-x" aria-label="Close event details"><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}
