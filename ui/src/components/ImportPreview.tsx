import { Button } from '@ui-sdk/react/button'
import { SegmentedControl, SegmentedControlIndicator, SegmentedControlItem } from '@ui-sdk/react/segmented-control'
import { canUppercaseAny, decisionFor, errorText, hasLowercase, updateRows, type Decision, type Decisions, type ImportRow } from '../paste'
import type { ImportPreviewState } from '../useImportPreview'

const STATUS: Record<ImportRow['status'], { label: string; tone: string }> = {
  new: { label: 'New', tone: 'ok' },
  update: { label: 'Update', tone: 'warn' },
  duplicate: { label: 'Duplicate', tone: '' },
  error: { label: 'Error', tone: 'danger' },
}

export function ImportPreview({ preview, decisions, fallback, uppercaseKeys, onDecide, onDecideAll, onToggleUppercase, onUppercaseAll }: {
  preview: ImportPreviewState
  decisions: Decisions
  fallback: Decision
  uppercaseKeys: string[]
  onDecide: (key: string, decision: 'update' | 'skip') => void
  onDecideAll: (decision: 'update' | 'skip') => void
  onToggleUppercase: (written: string) => void
  onUppercaseAll: () => void
}) {
  const { result, error, pending } = preview
  if (error) return <p className="form-error" role="alert">{error}</p>
  if (!result) return <p className="muted preview-status" role="status">{pending ? 'Checking…' : 'Nothing to preview yet.'}</p>

  const rows = result.rows
  const errors = rows.filter((r) => r.status === 'error')
  const hasUpdates = updateRows(rows).length > 0

  return (
    <div className="import-preview" aria-busy={pending}>
      {errors.length > 0 && (
        <div className="preview-errors" role="alert">
          <strong>{errors.length === 1 ? '1 line needs fixing' : `${errors.length} lines need fixing`}</strong>
          <ul>{errors.map((r) => <li key={r.line} className="mono">{errorText(r)}</li>)}</ul>
        </div>
      )}
      <div className="preview-actions">
        <span className="muted">{pending ? 'Checking…' : `${rows.length} ${rows.length === 1 ? 'entry' : 'entries'}`}</span>
        <div className="row">
          <Button disabled={!canUppercaseAny(rows, uppercaseKeys)} onClick={onUppercaseAll}>Uppercase all</Button>
          {hasUpdates && <Button onClick={() => onDecideAll('update')}>Update all</Button>}
          {hasUpdates && <Button onClick={() => onDecideAll('skip')}>Skip all</Button>}
        </div>
      </div>
      <div className="table-scroll preview-scroll">
        <table className="table">
          <thead>
            <tr><th>Key</th><th>Status</th><th>Length</th><th>Actions</th></tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.line}-${r.written}`} data-status={r.status}>
                <td className="mono">{r.status === 'error' ? <span className="muted">line {r.line}</span> : r.key}</td>
                <td><span className={`badge ${STATUS[r.status].tone}`}>{STATUS[r.status].label}</span></td>
                <td className="muted nowrap">{r.status === 'error' ? '—' : `${r.length} ${r.length === 1 ? 'char' : 'chars'}`}</td>
                <td>
                  <div className="row">
                    {r.status === 'update' && (
                      <SegmentedControl
                        aria-label={`What to do with ${r.key}`}
                        value={decisionFor(r, decisions, fallback)}
                        onValueChange={(next) => (next === 'update' || next === 'skip') && onDecide(r.written, next)}
                      >
                        <SegmentedControlIndicator />
                        <SegmentedControlItem value="update">Update</SegmentedControlItem>
                        <SegmentedControlItem value="skip">Skip</SegmentedControlItem>
                      </SegmentedControl>
                    )}
                    {r.status !== 'error' && r.status !== 'duplicate' && hasLowercase(r.written) && (
                      <Button aria-label={`${uppercaseKeys.includes(r.written) ? 'Keep as written' : 'Uppercase'} ${r.written}`} onClick={() => onToggleUppercase(r.written)}>
                        {uppercaseKeys.includes(r.written) ? 'Undo' : 'Uppercase'}
                      </Button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {result.warnings.length > 0 && <p className="note">{result.warnings.join('; ')}</p>}
    </div>
  )
}
