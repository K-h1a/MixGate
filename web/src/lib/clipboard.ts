type ToastListener = (message?: string) => void;

const listeners = new Set<ToastListener>();

export function subscribeCopyToast(listener: ToastListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function emitCopyToast(message?: string): void {
  listeners.forEach((fn) => fn(message));
}

function fallbackCopy(text: string): boolean {
  if (typeof document === 'undefined' || !document.body) {
    return false;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.left = '-9999px';
  ta.style.top = '0';
  ta.style.opacity = '0';
  ta.style.pointerEvents = 'none';
  document.body.appendChild(ta);
  let ok = false;
  try {
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(ta);
  }
  return ok;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) {
    return false;
  }
  if (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof navigator !== 'undefined' &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === 'function'
  ) {
    try {
      await navigator.clipboard.writeText(text);
      emitCopyToast();
      return true;
    } catch {
    }
  }
  const ok = fallbackCopy(text);
  if (ok) {
    emitCopyToast();
  }
  return ok;
}
