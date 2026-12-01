import { createRoot } from 'react-dom/client'
import { ShareApp } from './ShareApp'
import { isLinkKey } from './crypto'
import './share.css'

const { pathname, hash } = location
const id = pathname.slice(1)
const key = hash.slice(1)
history.replaceState(null, '', pathname)

createRoot(document.getElementById('root')!).render(
  <ShareApp id={id} linkKey={isLinkKey(key) ? key : null} />,
)
