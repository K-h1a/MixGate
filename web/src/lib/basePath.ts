export function getBasePath(): string {
  const meta = document.querySelector('meta[name="mixgate-base"]');
  const content = meta?.getAttribute('content')?.trim() ?? '';
  if (content && content !== '__MIXGATE_BASE__') {
    return content.endsWith('/') ? content.slice(0, -1) : content;
  }
  const segments = window.location.pathname.split('/').filter(Boolean);
  if (segments.length > 0) {
    return `/${segments[0]}`;
  }
  return '';
}
