import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { FileInput, FileInputDropzone, FileInputTrigger } from '@ui-sdk/react/file-input'
import { Input } from '@ui-sdk/react/input'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Tabs, TabsList, TabsPanel, TabsTab } from '@ui-sdk/react/tabs'
import { Textarea } from '@ui-sdk/react/textarea'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useMemo, useState } from 'react'
import { api, splitList, type ImportResult } from '../api'
import { ImportPreview } from '../components/ImportPreview'
import { buildDecisionLists, decideAll, errorRows, summarize, toggleUppercase, uppercaseAll, undecidedKeys, type Decisions } from '../paste'
import { useImportPreview } from '../useImportPreview'
import { ChooseContext } from '../components/ChooseContext'
import { PageHeader, Panel } from '../components/Page'
import { PromptStatus } from '../components/Prompt'
import { DownloadIcon, UploadIcon } from '../icons'
import { CONFIRM_ON_MAC, usePrompting } from '../prompt'
import { errorMessage, useVault } from '../vault'

const EXPORT_FORMATS = [
  { value: 'dotenv', label: '.env (dotenv)', file: '.env' },
  { value: 'json', label: 'JSON', file: 'secrets.json' },
  { value: 'shell', label: 'Shell exports', file: 'secrets.sh' },
  { value: 'tfvars', label: 'Terraform tfvars', file: 'secrets.auto.tfvars' },
  { value: 'tfvars-json', label: 'Terraform tfvars JSON', file: 'secrets.tfvars.json' },
]
const IMPORT_FORMATS = [{ value: 'auto', label: 'Detect from file' }, ...EXPORT_FORMATS.filter((f) => f.value !== 'shell')]

type Option = { value: string; label: string }

function Choice({ label, items, value, onValueChange, description }: {
  label: string
  items: Option[]
  value: string
  onValueChange: (value: string) => void
  description?: string
}) {
  return (
    <Field>
      <FieldLabel>{label}</FieldLabel>
      <Select items={items} value={value} onValueChange={(next) => next && onValueChange(String(next))}>
        <SelectTrigger><SelectValue /></SelectTrigger>
        <SelectContent>
          {items.map((item) => (
            <SelectItem key={item.value} value={item.value}>{item.label}<SelectItemIndicator /></SelectItem>
          ))}
        </SelectContent>
      </Select>
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  )
}

function Toggle({ label, help, checked, onCheckedChange }: { label: string; help: string; checked: boolean; onCheckedChange: (value: boolean) => void }) {
  return (
    <label className="switch-row">
      <span><strong>{label}</strong><small>{help}</small></span>
      <Switch checked={checked} onCheckedChange={onCheckedChange}><SwitchThumb /></Switch>
    </label>
  )
}

function ExportPanel() {
  const { selection, reveal, clearAfter } = useVault()
  const [format, setFormat] = useState('dotenv')
  const [prefix, setPrefix] = useState('')
  const [names, setNames] = useState('')
  const [lowercase, setLowercase] = useState(false)
  const [tf, setTf] = useState(false)
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)

  async function run() {
    const req = { ...selection, format, prefix, names: splitList(names), lowercase, tf }
    setPending(true)
    try {
      let warnings: string[] = []
      const shown = await reveal(`Export · ${format}`, async () => {
        const result = await api<{ text: string; warnings: string[] }>('export', 'POST', req)
        warnings = result.warnings
        return result.text
      }, {
        download: EXPORT_FORMATS.find((f) => f.value === format)?.file,
        copy: () => api('export', 'POST', { ...req, clipboard: true, clear_after: clearAfter }),
      })
      if (shown && warnings.length) toast.warning('Export warnings', { description: warnings.join('; ') })
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="split">
      <div className="stack">
        <div className="grid-2">
          <Choice label="Format" items={EXPORT_FORMATS} value={format} onValueChange={setFormat} />
          <Field>
            <FieldLabel>Key prefix</FieldLabel>
            <Input value={prefix} onValueChange={setPrefix} spellCheck={false} className="mono" placeholder="APP_" />
          </Field>
        </div>
        <Field>
          <FieldLabel>Only these keys</FieldLabel>
          <Input value={names} onValueChange={setNames} spellCheck={false} className="mono" placeholder="All keys" />
          <FieldDescription>Comma separated. Leave empty to export everything.</FieldDescription>
        </Field>
        <Toggle label="Lowercase names" help="Useful for Terraform variables." checked={lowercase} onCheckedChange={setLowercase} />
        <Toggle label="Add TF_VAR_ copies" help="Each key also appears as TF_VAR_<name>." checked={tf} onCheckedChange={setTf} />
        <div className="row end">
          <PromptStatus waiting={waiting} />
          <Button data-variant="solid" disabled={pending} onClick={run}><DownloadIcon />{waiting ? CONFIRM_ON_MAC : 'Reveal export'}</Button>
        </div>
      </div>
      <aside className="callout">
        <strong>What happens</strong>
        <ol>
          <li>One Touch ID approval decrypts the selected keys.</li>
          <li>The text appears for 30 seconds in a reveal window.</li>
          <li>Copy it on your Mac (auto-clears) or download a plaintext file.</li>
        </ol>
        <p>Exports quote values so they are safe to <code>source</code> in a shell.</p>
      </aside>
    </div>
  )
}

function ImportPanel() {
  const { selection, refresh } = useVault()
  const [files, setFiles] = useState<File[]>([])
  const [text, setText] = useState('')
  const [format, setFormat] = useState('auto')
  const [prefix, setPrefix] = useState('')
  const [strip, setStrip] = useState('')
  const [expand, setExpand] = useState(false)
  const [skipInvalid, setSkipInvalid] = useState(false)
  const [noHint, setNoHint] = useState(false)
  const [decisions, setDecisions] = useState<Decisions>({})
  const [uppercaseKeys, setUppercaseKeys] = useState<string[]>([])
  const [summary, setSummary] = useState('')
  const [pending, setPending] = useState(false)
  const waiting = usePrompting(pending)
  const filename = files[0]?.name ?? ''

  const request = useMemo(() => ({
    ...selection, text, format, filename, prefix, strip_prefix: strip, expand, skip_invalid: skipInvalid, no_hint: noHint,
    source: 'import', uppercase_keys: uppercaseKeys,
  }), [selection, text, format, filename, prefix, strip, expand, skipInvalid, noHint, uppercaseKeys])
  const preview = useImportPreview(request, text.trim() !== '')
  // A decision made for one environment must not carry over to another.
  useEffect(() => setDecisions({}), [selection.project, selection.env])
  const rows = preview.result?.rows ?? []
  const undecided = undecidedKeys(rows, decisions, '')
  const ready = !!preview.result && !preview.pending && rows.length > 0 && errorRows(rows).length === 0 && undecided.length === 0

  function chooseFiles(next: File[]) {
    const file = next[0]
    if (file && file.size > 5 * 1024 * 1024) {
      toast.error('That file is larger than the 5 MiB import limit.')
      setFiles([])
      return
    }
    setFiles(next)
    file?.text().then(setText)
  }

  async function apply() {
    if (!ready) return
    const { update, skip } = buildDecisionLists(rows, decisions, '')
    setPending(true)
    try {
      const result = await api<ImportResult>('import', 'POST', { ...request, update, skip, dry_run: false })
      setText('')
      setFiles([])
      setDecisions({})
      setUppercaseKeys([])
      setSummary(summarize(result))
      await refresh()
      toast.success(`Imported into ${selection.project}/${selection.env}`, {
        description: summarize(result) + (result.warnings.length ? ' ' + result.warnings.join('; ') : ''),
      })
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="split plan-wide">
      <div className="stack">
        <FileInput accept=".env,.tfvars,.json,text/plain,application/json" value={files} onValueChange={chooseFiles}>
          <FileInputDropzone className="dropzone">
            <UploadIcon />
            <p><strong>{filename || 'Drop a .env, .tfvars or .json file'}</strong></p>
            <p className="muted">{filename ? `${text.length.toLocaleString()} characters loaded` : 'Or paste the contents below.'}</p>
            <FileInputTrigger>Choose file</FileInputTrigger>
          </FileInputDropzone>
        </FileInput>
        <Field>
          <FieldLabel>Contents</FieldLabel>
          <Textarea value={text} onValueChange={(next) => { setText(next); setSummary('') }} rows={7} spellCheck={false} autoComplete="off" className="mono" placeholder={'API_KEY=…\nDATABASE_URL=…'} />
        </Field>
        <div className="grid-2">
          <Choice label="Format" items={IMPORT_FORMATS} value={format} onValueChange={setFormat} />
          <Field>
            <FieldLabel>Add prefix</FieldLabel>
            <Input value={prefix} onValueChange={setPrefix} spellCheck={false} className="mono" />
          </Field>
          <Field>
            <FieldLabel>Strip prefix</FieldLabel>
            <Input value={strip} onValueChange={setStrip} spellCheck={false} className="mono" />
          </Field>
        </div>
        <Toggle label="Expand references" help="Resolve ${VAR} references in dotenv files." checked={expand} onCheckedChange={setExpand} />
        <Toggle label="Skip invalid entries" help="Ignore bad key names and non-string values instead of failing." checked={skipInvalid} onCheckedChange={setSkipInvalid} />
        <Toggle label="No plaintext hints" help="Do not keep the first characters of each value in the clear." checked={noHint} onCheckedChange={setNoHint} />
      </div>

      <aside className="plan">
        <header>
          <strong>Import plan</strong>
          <span className={ready ? 'badge ok' : 'badge'}>{ready ? 'Ready' : undecided.length > 0 ? `${undecided.length} to decide` : 'Not ready'}</span>
        </header>
        {summary && <p className="import-summary" role="status">{summary}</p>}
        {text.trim() ? (
          <ImportPreview
            preview={preview}
            decisions={decisions}
            fallback=""
            uppercaseKeys={uppercaseKeys}
            onDecide={(key, decision) => setDecisions((d) => ({ ...d, [key]: decision }))}
            onDecideAll={(decision) => setDecisions(decideAll(rows, decision))}
            onToggleUppercase={(written) => setUppercaseKeys((keys) => toggleUppercase(keys, written))}
            onUppercaseAll={() => setUppercaseKeys((keys) => uppercaseAll(rows, keys))}
          />
        ) : (
          <p className="muted">Add contents and the plan appears here. Keys that already exist need an Update or Skip choice before you can import.</p>
        )}
        <Button data-variant="solid" disabled={pending || !ready} onClick={apply}>
          {waiting ? CONFIRM_ON_MAC : `Import into ${selection.env}`}
        </Button>
      </aside>
    </div>
  )
}

export function TransferView() {
  const { currentEnv } = useVault()
  if (!currentEnv) {
    return <ChooseContext title="Import & export" description="Move secrets in and out as dotenv, JSON, shell or Terraform files." />
  }
  return (
    <div className="page">
      <PageHeader
        title="Import & export"
        description="Move secrets in and out as dotenv, JSON, shell or Terraform files. Files you export or import are plaintext."
      />
      <Panel>
        <Tabs defaultValue="export" className="tabs">
          <TabsList>
            <TabsTab value="export"><DownloadIcon />Export</TabsTab>
            <TabsTab value="import"><UploadIcon />Import</TabsTab>
          </TabsList>
          <TabsPanel value="export"><ExportPanel /></TabsPanel>
          <TabsPanel value="import"><ImportPanel /></TabsPanel>
        </Tabs>
      </Panel>
    </div>
  )
}
