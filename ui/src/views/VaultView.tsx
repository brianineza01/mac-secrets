import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { toast } from '@ui-sdk/react/toast'
import { useState } from 'react'
import { lockNow, removeEnvironment, removeProject } from '../actions'
import { api, formatDate } from '../api'
import { AccessCell, PolicyDialog } from '../components/Access'
import { PageHeader, Panel, Stat } from '../components/Page'
import { SyncPanel } from '../components/SyncPanel'
import { FingerprintIcon, FolderIcon, KeyIcon, LockIcon, PlusIcon, TerminalIcon, TrashIcon } from '../icons'
import { pathOf } from '../locks'
import { errorMessage, useVault } from '../vault'

export function VaultView() {
  const { status, projects, refresh, syncLocks, clearAfter, setClearAfter, hrefFor, setCreating } = useVault()
  const [policy, setPolicy] = useState({ path: '', open: false })
  const policyEnv = projects.flatMap((p) => p.environments).find((e) => pathOf(e) === policy.path) ?? null
  const envCount = projects.reduce((n, p) => n + p.environments.length, 0)

  async function initialize() {
    try {
      const result = await api<{ created: boolean }>('init', 'POST', {})
      await refresh()
      toast.success(result.created ? 'Master key created in your Keychain' : 'Master key already present')
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  return (
    <div className="page">
      <PageHeader title="Vault" description="Where your secrets live, how they are protected, and how this session behaves." />

      <div className="stats">
        <Stat icon={<KeyIcon />} label="Active secrets" value={status?.secret_count ?? '—'} hint={`${projects.length} projects · ${envCount} environments`} />
        <Stat
          icon={<LockIcon />}
          label="Master key"
          value={status?.master_key_present ? 'In Keychain' : 'Not created'}
          hint={status?.master_key_present ? 'AES-256-GCM, never uploaded' : 'Created on first add, or initialize now'}
        />
        <Stat
          icon={<FingerprintIcon />}
          label="Approval"
          value={status?.auth.Available ? status.auth.Biometry || 'Mac password' : 'Unavailable'}
          hint={status?.auth.Available ? 'Falls back to your Mac password' : status?.auth.Detail}
        />
      </div>

      <div className="split">
        <Panel title="Status">
          <dl className="facts">
            <dt>Database</dt>
            <dd className="mono break">{status?.db_path}</dd>
          </dl>
          {!status?.master_key_present && (
            <div className="row">
              <Button data-variant="solid" onClick={initialize}><LockIcon />Initialize master key</Button>
            </div>
          )}
        </Panel>

        <Panel title="This session">
          <div className="stack">
            <Field>
              <FieldLabel>Clipboard clear delay</FieldLabel>
              <Input value={clearAfter} onValueChange={setClearAfter} spellCheck={false} className="mono" />
              <FieldDescription>A Go duration such as 45s or 2m; 0 turns clearing off. Your Mac clipboard is cleared only if it has not changed since the copy.</FieldDescription>
            </Field>
            <div className="callout">
              <strong><TerminalIcon />Shell sessions</strong>
              <p>Injecting secrets into a shell or process happens in your terminal: <code>mac-secrets shell</code>, <code>inject</code> or <code>run</code>.</p>
            </div>
          </div>
        </Panel>
      </div>

      <SyncPanel />

      <Panel
        title="Projects & environments"
        description="Remove what you no longer need. Removing anything that still holds secrets asks again before wiping them."
        actions={<Button onClick={() => setCreating({ kind: 'project' })}><PlusIcon />New project</Button>}
      >
        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr><th>Project</th><th>Environment</th><th>Secrets</th><th>Access</th><th className="col-created">Created</th><th className="col-actions"><span className="visually-hidden">Actions</span></th></tr>
            </thead>
            <tbody>
              {projects.flatMap((p) => [
                <tr key={p.name} className="group-row">
                  <td><span className="cell-icon"><FolderIcon /><strong>{p.name}</strong></span></td>
                  <td className="muted">{p.environments.length} environment{p.environments.length === 1 ? '' : 's'}</td>
                  <td>{p.secret_count}</td>
                  <td />
                  <td className="muted col-created">{formatDate(p.created_at)}</td>
                  <td className="col-actions">
                    <div className="row-actions">
                      <Button className="ghost" onClick={() => setCreating({ kind: 'env', project: p.name })}><PlusIcon />Environment</Button>
                      <Button data-variant="destructive" onClick={() => removeProject(p.name, () => refresh())}><TrashIcon />Remove project</Button>
                    </div>
                  </td>
                </tr>,
                ...p.environments.map((e) => {
                  return (
                    <tr key={`${p.name}/${e.name}`}>
                      <td />
                      <td>
                        <a className="link" href={hrefFor({ project: p.name, env: e.name, view: 'secrets' })}>{e.name}</a>
                      </td>
                      <td>{e.secret_count}</td>
                      <td><AccessCell env={e} onChangePolicy={() => setPolicy({ path: pathOf(e), open: true })} onLock={() => lockNow({ project: p.name, env: e.name }, () => syncLocks())} /></td>
                      <td className="muted col-created">{formatDate(e.created_at)}</td>
                      <td className="col-actions">
                        <div className="row-actions">
                          <Button className="ghost danger-text" onClick={() => removeEnvironment({ project: p.name, env: e.name }, () => refresh())}>Remove</Button>
                        </div>
                      </td>
                    </tr>
                  )
                }),
              ])}
            </tbody>
          </table>
        </div>
      </Panel>

      <PolicyDialog
        env={policyEnv}
        open={policy.open}
        onClose={() => setPolicy((current) => ({ ...current, open: false }))}
        returnFocus={() => document.querySelector<HTMLElement>(`[data-policy-for="${CSS.escape(policy.path)}"]`)}
      />
    </div>
  )
}
