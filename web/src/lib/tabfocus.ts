// Which dock tab should take keyboard focus the moment its button exists. A tab moved by keyboard is re-created in its new
// group (a different component instance), so the instance that handled the key cannot focus it by id: the button that
// mounts with the wanted id does it.
let wanted = '';

export function wantFocus(id: string): void {
  wanted = id;
}

/** Svelte action for a tab button. */
export function takeFocus(node: HTMLElement, id: string): void {
  if (wanted === id) {
    wanted = '';
    node.focus();
  }
}
