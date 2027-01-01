/**
 * Bind WAI-ARIA roving tabindex and ArrowLeft/ArrowRight/Home/End keyboard
 * navigation to a horizontal tablist.
 */
export function bindTablistKeyboard(
  tabs: readonly HTMLButtonElement[],
  onSelect: (tab: HTMLButtonElement) => void
): void {
  if (tabs.length === 0) return;

  for (let i = 0; i < tabs.length; i++) {
    const tab = tabs[i];
    tab.addEventListener('keydown', (event) => {
      let nextIdx = -1;
      if (event.key === 'ArrowRight') {
        nextIdx = (i + 1) % tabs.length;
      } else if (event.key === 'ArrowLeft') {
        nextIdx = (i - 1 + tabs.length) % tabs.length;
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = tabs.length - 1;
      } else {
        return;
      }
      event.preventDefault();
      const target = tabs[nextIdx];
      onSelect(target);
      target.focus();
    });
  }
}

export function syncTabSelection(
  tabs: readonly HTMLButtonElement[],
  activeTab: HTMLButtonElement
): void {
  for (const tab of tabs) {
    const selected = tab === activeTab;
    tab.setAttribute('aria-selected', selected ? 'true' : 'false');
    tab.tabIndex = selected ? 0 : -1;
  }
}
