import { useEffect, useRef, useState } from 'react';
import { Check } from 'lucide-react';
import { subscribeCopyToast } from '../../lib/clipboard';
import { useI18n } from '../../i18n/I18nContext';

export function ToastHost() {
  const { t } = useI18n();
  const [message, setMessage] = useState<string | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return subscribeCopyToast((customMsg) => {
      setMessage(customMsg || t.copied);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => {
        setMessage(null);
        timerRef.current = null;
      }, 2000);
    });
  }, [t.copied]);

  if (!message) {
    return null;
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className="pointer-events-none fixed bottom-5 end-5 z-[100] flex items-center gap-2 rounded-lg border border-emerald-500/35 bg-panel px-3.5 py-2 text-xs font-medium text-emerald-600 shadow-lg dark:text-emerald-400"
    >
      <span className="flex h-5 w-5 items-center justify-center rounded-full bg-emerald-500/15">
        <Check className="h-3.5 w-3.5 text-emerald-500" />
      </span>
      <span>{message}</span>
    </div>
  );
}
