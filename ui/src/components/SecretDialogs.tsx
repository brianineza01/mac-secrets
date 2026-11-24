import { confirm } from '@ui-sdk/react/alert-dialog'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { Input } from '@ui-sdk/react/input'
import { NumberInput, NumberInputControl, NumberInputDecrement, NumberInputGroup, NumberInputIncrement } from '@ui-sdk/react/number-input'
import { SegmentedControl, SegmentedControlIndicator, SegmentedControlItem } from '@ui-sdk/react/segmented-control'
import { Select, SelectContent, SelectItem, SelectItemIndicator, SelectTrigger, SelectValue } from '@ui-sdk/react/select'
import { Switch, SwitchThumb } from '@ui-sdk/react/switch'
import { Textarea } from '@ui-sdk/react/textarea'
import { toast } from '@ui-sdk/react/toast'
import { useState } from 'react'
import { api, ApiError, type Selection } from '../api'
import { KeyIcon, PencilIcon } from '../icons'
import { FormDialog } from './FormDialog'

export const CHARSETS = [
  { value: 'alnum', label: 'Alphanumeric' },
  { value: 'hex', label: 'Hex' },
  { value: 'base64', label: 'Base64' },
  { value: 'ascii', label: 'ASCII symbols' },
  { value: 'numeric', label: 'Numeric' },
]

export function CharsetSelect({ value, onValueChange }: { value: string; onValueChange: (value: string) => void }) {
  return (
    <Select items={CHARSETS} value={value} onValueChange={(next) => next && onValueChange(String(next))}>
      <SelectTrigger><SelectValue /></SelectTrigger>
      <SelectContent>
        {CHARSETS.map((c) => (
          <SelectItem key={c.value} value={c.value}>
            {c.label}
            <SelectItemIndicator />
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

export function LengthInput({ value, onValueChange }: { value: number; onValueChange: (value: number) => void }) {
  return (
    <NumberInput value={value} min={1} max={4096} onValueChange={(next) => onValueChange(next ?? 32)}>
      <NumberInputGroup>
        <NumberInputDecrement aria-label="Shorter" />
        <NumberInputControl />
        <NumberInputIncrement aria-label="Longer" />
      </NumberInputGroup>
    </NumberInput>
  )
}

export type SecretTarget = { mode: 'add' } | { mode: 'update'; name: string }

export function SecretDialog({ target, selection, onClose, onSaved }: {
  target: SecretTarget | null
  selection: Selection
  onClose: () => void
  onSaved: (name: string) => Promise<void>
}) {
  const [source, setSource] = useState<'value' | 'generate'>('value')
  const [charset, setCharset] = useState('alnum')
  const [length, setLength] = useState(32)
  const [noHint, setNoHint] = useState(false)
  const updating = target?.mode === 'update'

  function reset() {
    setSource('value')
    setNoHint(false)
  }

  return (
    <FormDialog
      open={target !== null}
      onOpenChange={(open) => { if (!open) { reset(); onClose() } }}
      title={updating ? `Update ${target.name}` : 'Add secret'}
      description={<>Stored in <strong>{selection.project}/{selection.env}</strong>, encrypted with your Keychain master key.</>}
      icon={updating ? <PencilIcon /> : <KeyIcon />}
      submitLabel={updating ? 'Replace value' : 'Save secret'}
      wide
      onSubmit={async (data, form) => {
        const name = updating ? target.name : String(data.get('name'))
        const generate = source === 'generate'
        const body = { ...selection, name, value: generate ? '' : String(data.get('value') ?? ''), generate, length, charset, no_hint: noHint }
        let created = !updating
        try {
          await api('secrets', updating ? 'PUT' : 'POST', body)
        } catch (error) {
          if (updating || !(error instanceof ApiError) || error.status !== 409) throw error
          const replace = await confirm({
            title: `${name} already exists`,
            description: 'Replace its value? You will be asked to approve with Touch ID.',
            confirmLabel: 'Replace',
          })
          if (!replace) throw new Error(`${name} was left unchanged.`)
          await api('secrets', 'PUT', body)
          created = false
        }
        form.reset()
        reset()
        await onSaved(name)
        toast.success(`${created ? 'Added' : 'Updated'} ${name}`, { description: generate ? `Generated ${length} ${charset} ${charset === 'hex' || charset === 'base64' ? 'bytes' : 'characters'}.` : undefined })
      }}
    >
      {!updating && (
        <Field name="name">
          <FieldLabel>Name</FieldLabel>
          <Input required maxLength={256} spellCheck={false} autoFocus className="mono" placeholder="e.g. API_KEY" />
        </Field>
      )}
      <Field>
        <FieldLabel>Value</FieldLabel>
        <SegmentedControl value={source} onValueChange={(next) => next && setSource(next as 'value' | 'generate')}>
          <SegmentedControlIndicator />
          <SegmentedControlItem value="value">Enter a value</SegmentedControlItem>
          <SegmentedControlItem value="generate">Generate randomly</SegmentedControlItem>
        </SegmentedControl>
      </Field>
      {source === 'value' ? (
        <>
          <Field name="value">
            <FieldLabel className="visually-hidden">Secret value</FieldLabel>
            <Textarea rows={3} spellCheck={false} autoComplete="off" className="mono" autoFocus={updating} placeholder="Paste or type the secret" />
          </Field>
          <label className="switch-row">
            <span>
              <strong>Skip the plaintext hint</strong>
              <small>Otherwise the first characters are kept in the clear so you can tell values apart.</small>
            </span>
            <Switch checked={noHint} onCheckedChange={setNoHint}><SwitchThumb /></Switch>
          </label>
        </>
      ) : (
        <div className="grid-2">
          <Field>
            <FieldLabel>Length</FieldLabel>
            <LengthInput value={length} onValueChange={setLength} />
            <FieldDescription>Hex and base64 count bytes.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel>Characters</FieldLabel>
            <CharsetSelect value={charset} onValueChange={setCharset} />
            <FieldDescription>Generated values never keep a hint.</FieldDescription>
          </Field>
        </div>
      )}
      {updating && <p className="note">Replacing an existing value asks for Touch ID or your Mac password.</p>}
    </FormDialog>
  )
}

export function RenameDialog({ name, selection, onClose, onSaved }: {
  name: string | null
  selection: Selection
  onClose: () => void
  onSaved: (name: string) => Promise<void>
}) {
  return (
    <FormDialog
      open={name !== null}
      onOpenChange={(open) => { if (!open) onClose() }}
      title={`Rename ${name ?? ''}`}
      description="History keeps the old name for past events."
      icon={<PencilIcon />}
      submitLabel="Rename"
      onSubmit={async (data) => {
        const newName = String(data.get('new_name'))
        await api('secrets/rename', 'POST', { ...selection, name, new_name: newName })
        await onSaved(newName)
        toast.success(`Renamed ${name} to ${newName}`)
      }}
    >
      <Field name="new_name">
        <FieldLabel>New name</FieldLabel>
        <Input required maxLength={256} spellCheck={false} autoFocus className="mono" defaultValue={name ?? ''} />
      </Field>
    </FormDialog>
  )
}
