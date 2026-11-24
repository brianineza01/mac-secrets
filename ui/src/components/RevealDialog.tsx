import { Button } from '@ui-sdk/react/button'
import { Dialog, DialogBackdrop, DialogClose, DialogContent, DialogDescription, DialogTitle } from '@ui-sdk/react/dialog'
import { Progress, ProgressIndicator, ProgressTrack } from '@ui-sdk/react/progress'
import { toast } from '@ui-sdk/react/toast'
import { useEffect, useState } from 'react'
import { CopyIcon, DownloadIcon, EyeIcon, XIcon } from '../icons'
import { errorMessage, useVault } from '../vault'

const VISIBLE_SECONDS = 30

export function RevealDialog() {
  const { revealed, hide, clearAfter } = useVault()
  const [remaining, setRemaining] = useState(VISIBLE_SECONDS)

  useEffect(() => {
    if (!revealed) return
    const started = Date.now()
    setRemaining(VISIBLE_SECONDS)
    const timer = setInterval(() => {
      const left = VISIBLE_SECONDS - (Date.now() - started) / 1000
      if (left <= 0) hide()
      else setRemaining(left)
    }, 200)
    return () => clearInterval(timer)
  }, [revealed, hide])

  async function copyOnMac() {
    if (!revealed?.copy) return
    try {
      await revealed.copy()
      toast.success('Copied on your Mac', { description: clearAfter === '0' || clearAfter === '0s' ? 'Clipboard clearing is off.' : `Clears in ${clearAfter} if unchanged.` })
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  async function copyInBrowser() {
    if (!revealed) return
    try {
      if (!navigator.clipboard) throw new Error('Browser clipboard is unavailable; use Copy on Mac.')
      await navigator.clipboard.writeText(revealed.text)
      toast.warning('Copied to the browser clipboard', { description: 'This copy is not cleared automatically.' })
    } catch (error) {
      toast.error(errorMessage(error))
    }
  }

  function download() {
    if (!revealed?.download) return
    const url = URL.createObjectURL(new Blob([revealed.text], { type: 'text/plain;charset=utf-8' }))
    const a = document.createElement('a')
    a.href = url
    a.download = revealed.download
    a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.warning(`Downloaded ${revealed.download}`, { description: 'The file is plaintext. Delete it when you are done.' })
  }

  return (
    <Dialog open={revealed !== null} onOpenChange={(open) => { if (!open) hide() }}>
      <DialogBackdrop />
      <DialogContent className="reveal-dialog" initialFocus=".reveal-value">
        <header className="dialog-head">
          <span className="dialog-icon"><EyeIcon /></span>
          <div>
            <DialogTitle className="mono">{revealed?.title}</DialogTitle>
            <DialogDescription>Plaintext is visible for {Math.ceil(remaining)}s, then hidden.</DialogDescription>
          </div>
        </header>
        <Progress className="reveal-timer" value={remaining} max={VISIBLE_SECONDS} aria-label="Time until hidden">
          <ProgressTrack>
            <ProgressIndicator />
          </ProgressTrack>
        </Progress>
        <pre className="reveal-value" tabIndex={0}>{revealed?.text}</pre>
        <div className="dialog-actions">
          {revealed?.download && (
            <Button onClick={download}><DownloadIcon />Download</Button>
          )}
          <Button onClick={copyInBrowser}><CopyIcon />Browser copy</Button>
          {revealed?.copy && (
            <Button data-variant="solid" onClick={copyOnMac}><CopyIcon />Copy on Mac</Button>
          )}
        </div>
        <DialogClose className="dialog-x" aria-label="Hide now"><XIcon /></DialogClose>
      </DialogContent>
    </Dialog>
  )
}
