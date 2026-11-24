import { Button } from '@ui-sdk/react/button'
import { Field, FieldDescription, FieldLabel } from '@ui-sdk/react/field'
import { SegmentedControl, SegmentedControlIndicator, SegmentedControlItem } from '@ui-sdk/react/segmented-control'
import { toast } from '@ui-sdk/react/toast'
import { Toggle } from '@ui-sdk/react/toggle'
import { useState } from 'react'
import { api } from '../api'
import { PageHeader, Panel } from '../components/Page'
import { CHARSETS, LengthInput } from '../components/SecretDialogs'
import { DiceIcon } from '../icons'
import { errorMessage, useVault } from '../vault'

const PRESETS = [
  { label: 'API token', length: 32, charset: 'alnum' },
  { label: 'Signing key', length: 32, charset: 'hex' },
  { label: 'Session secret', length: 48, charset: 'base64' },
  { label: 'Strong password', length: 24, charset: 'ascii' },
  { label: 'PIN', length: 6, charset: 'numeric' },
]

export function GeneratorView() {
  const { reveal } = useVault()
  const [length, setLength] = useState(32)
  const [charset, setCharset] = useState('alnum')
  const bytes = charset === 'hex' || charset === 'base64'

  async function generate() {
    try {
      await reveal('Generated value', async () => (await api<{ value: string }>('generate', 'POST', { length, charset })).value)
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  return (
    <div className="page">
      <PageHeader
        title="Generator"
        description="Create a random value without storing it. To store one, use Add secret → Generate randomly."
      />
      <div className="split">
        <Panel title="Settings">
          <div className="stack">
            <Field>
              <FieldLabel>Characters</FieldLabel>
              <SegmentedControl value={charset} onValueChange={(v) => v && setCharset(String(v))} className="segmented-wrap">
                <SegmentedControlIndicator />
                {CHARSETS.map((c) => <SegmentedControlItem key={c.value} value={c.value}>{c.label}</SegmentedControlItem>)}
              </SegmentedControl>
            </Field>
            <Field>
              <FieldLabel>Length</FieldLabel>
              <LengthInput value={length} onValueChange={setLength} />
              <FieldDescription>{bytes ? `${length} random bytes, encoded as ${charset}.` : `${length} characters.`}</FieldDescription>
            </Field>
            <div className="row end">
              <Button data-variant="solid" onClick={generate}><DiceIcon />Generate</Button>
            </div>
          </div>
        </Panel>
        <Panel title="Presets" description="Common shapes for new credentials.">
          <div className="presets">
            {PRESETS.map((p) => (
              <Toggle
                key={p.label}
                className="preset"
                pressed={p.length === length && p.charset === charset}
                onPressedChange={() => { setLength(p.length); setCharset(p.charset) }}
              >
                <strong>{p.label}</strong>
                <span>{p.length} {p.charset === 'hex' || p.charset === 'base64' ? 'bytes' : 'chars'} · {CHARSETS.find((c) => c.value === p.charset)?.label}</span>
              </Toggle>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  )
}
