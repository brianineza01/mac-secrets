import { createRoot } from 'react-dom/client'
import { ShareApp } from './ShareApp'
import { isLinkKey } from './crypto'
import '@ui-sdk/core/web.css'
import '../theme.css'
import './share.css'

const { pathname, hash } = location
const id = pathname.replace(/\/+$/, '').slice(1)
const key = hash.slice(1)
history.replaceState(null, '', pathname)

createRoot(document.getElementById('root')!).render(
  <ShareApp id={id} linkKey={/^[A-Za-z0-9_-]+$/.test(id) && isLinkKey(key) ? key : null} />,
)
