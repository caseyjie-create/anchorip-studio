export function actionMenuStyle(button: HTMLButtonElement) {
  const { top, bottom, right } = button.getBoundingClientRect()
  const margin = 12
  const gap = 4
  const width = Math.min(256, window.innerWidth - margin * 2)
  const above = top - gap - margin
  const below = window.innerHeight - bottom - gap - margin
  // Language, enabled features and the selected record all affect menu height.
  return {
    width,
    minWidth: 0,
    left: Math.max(margin, Math.min(right - width, window.innerWidth - margin - width)),
    ...(below >= above ? { top: bottom + gap } : { bottom: window.innerHeight - top + gap }),
    maxHeight: Math.max(below, above),
    overscrollBehavior: 'contain',
    display: 'grid',
    gridAutoRows: 'max-content',
  } as const
}

export type ActionMenuStyle = ReturnType<typeof actionMenuStyle>

export function listenForMenuDismiss(close: () => void) {
  const onScroll = (event: Event) => {
    if (event.target instanceof Element && event.target.closest('.action-menu')) return
    close()
  }
  const onKey = (event: KeyboardEvent) => {
    if (event.key === 'Escape') close()
  }
  const capture = { capture: true }
  window.addEventListener('click', close)
  window.addEventListener('scroll', onScroll, capture)
  window.addEventListener('resize', close)
  window.addEventListener('keydown', onKey)
  return () => {
    window.removeEventListener('click', close)
    window.removeEventListener('scroll', onScroll, capture)
    window.removeEventListener('resize', close)
    window.removeEventListener('keydown', onKey)
  }
}
