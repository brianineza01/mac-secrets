import { Button } from '@ui-sdk/react/button'
import { Field, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { NumberInput, NumberInputControl, NumberInputGroup } from '@ui-sdk/react/number-input'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { toast } from '@ui-sdk/react/toast'
import { useCallback, useEffect, useState } from 'react'
import { agentName, eventTarget, via } from '../activity'
import { api, formatDate, query, relativeTime, type HistoryEvent } from '../api'
import { EventDetails } from '../components/EventDetails'
import { Empty, PageHeader, Panel } from '../components/Page'
import { ActivityIcon, MoreIcon, RefreshIcon } from '../icons'
import { errorMessage, useVault } from '../vault'

function tone(action: string) {
  if (/reveal|copy|export|show|inject|run|shell/.test(action)) return 'reveal'
  if (/remove|delete|eject|denied/.test(action)) return 'danger'
  if (/add|create|update|set|import|rename|init|use/.test(action)) return 'write'
  return ''
}

export function ActivityView() {
  const { selection, currentEnv } = useVault()
  const [events, setEvents] = useState<HistoryEvent[]>([])
  const [secret, setSecret] = useState('')
  const [action, setAction] = useState('')
  const [limit, setLimit] = useState(100)
  const [allChosen, setAll] = useState(false)
  const all = allChosen || !currentEnv
  const [loading, setLoading] = useState(false)
  const [applied, setApplied] = useState({ secret: '', action: '', limit: 100 })
  const [selected, setSelected] = useState<HistoryEvent | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params: Record<string, string | number | boolean> = { ...applied, all }
      if (!all) Object.assign(params, selection)
      setEvents(await api<HistoryEvent[]>('history?' + query(params)))
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setLoading(false)
    }
  }, [selection, all, applied])

  useEffect(() => {
    load()
  }, [load])

  return (
    <div className="page">
      <PageHeader
        title="Activity"
        description={
          all
            ? 'Every reveal, change and refused prompt across the vault, with who did it and from where. Values never appear in history.'
            : <>Every reveal, change and refused prompt in <strong>{selection.project}/{selection.env}</strong>, with who did it and from where. Values never appear in history.</>
        }
        actions={<Button onClick={load}><RefreshIcon />Refresh</Button>}
      />
      <Panel className="table-panel">
        <form
          className="filters"
          onSubmit={(event) => {
            event.preventDefault()
            setApplied({ secret: secret.trim(), action: action.trim(), limit })
          }}
        >
          <Field>
            <FieldLabel>Secret</FieldLabel>
            <Input value={secret} onValueChange={setSecret} spellCheck={false} className="mono" placeholder="Any" />
          </Field>
          <Field>
            <FieldLabel>Actions</FieldLabel>
            <Input value={action} onValueChange={setAction} spellCheck={false} placeholder="reveal, denied, env.create" />
          </Field>
          <Field className="narrow">
            <FieldLabel>Limit</FieldLabel>
            <NumberInput value={limit} min={0} onValueChange={(v) => setLimit(v ?? 0)}>
              <NumberInputGroup><NumberInputControl /></NumberInputGroup>
            </NumberInput>
          </Field>
          <label className="inline-switch">
            <Switch checked={all} disabled={!currentEnv} onCheckedChange={setAll}><SwitchThumb /></Switch>
            All projects
          </label>
          <Button type="submit" data-variant="solid">Apply filters</Button>
        </form>

        {events.length === 0 ? (
          <Empty icon={<ActivityIcon />} title={loading ? 'Loading…' : 'No activity matches'} />
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr>
                  <th>When</th><th>Action</th><th>Context</th><th>Secret</th><th>Who</th><th className="col-minor">Detail</th>
                  <th className="col-actions"><span className="visually-hidden">Details</span></th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => {
                  const agent = agentName(e.invocation)
                  return (
                    <tr key={e.id} data-denied={e.auth === 'denied' || undefined}>
                      <td title={formatDate(e.at)} className="nowrap">{relativeTime(e.at)}</td>
                      <td><span className={`badge ${tone(e.action)}`}>{e.action.replace(/^secret\./, '')}</span></td>
                      <td className="muted nowrap">{e.project}{e.env && `/${e.env}`}</td>
                      <td className="mono">{e.secret || <span className="muted">—</span>}</td>
                      <td className="who-cell">
                        {e.invocation ? (
                          <>
                            <span className="who-user">{e.invocation.user || '—'}</span>
                            <span className="who-via">
                              <span className="mono">{via(e.invocation)}</span>
                              {agent && <span className="badge warn" title="A parent process looks like a coding agent">{agent}</span>}
                            </span>
                          </>
                        ) : <span className="muted">Not recorded</span>}
                      </td>
                      <td className="muted col-minor">{e.detail || '—'}</td>
                      <td className="col-actions">
                        <Button
                          className="icon-button ghost"
                          aria-label={`Details of ${e.action} ${eventTarget(e)} at ${formatDate(e.at)}`}
                          onClick={() => setSelected(e)}
                        >
                          <MoreIcon />
                        </Button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <EventDetails event={selected} onClose={() => setSelected(null)} />
    </div>
  )
}
