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
      className="glass-modal pointer-events-none fixed bottom-4 end-4 z-[100] flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium text-ink"
    >
      <Check className="h-3.5 w-3.5 text-accent" />
      <span>{message}</span>
    </div>
  );
}
