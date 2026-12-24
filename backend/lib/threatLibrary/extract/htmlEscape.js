/** Text → HTML text / double-quoted attribute value. */
export function escapeHtmlText(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
