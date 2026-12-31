/// <reference types="vite/client" />
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App'
import { installTrayIdle } from './utils/tray-idle'
import './styles.css'

const disposeTrayIdle = installTrayIdle()
if (import.meta.hot) import.meta.hot.dispose(disposeTrayIdle)

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
