import { Bot } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import { Badge, Card } from '../components/ui/Primitives';

export function BotPage() {
  const { lang } = useI18n();
  const isFA = lang === 'fa';

  return (
    <div className="mx-auto flex min-h-[60vh] max-w-lg items-center justify-center py-8">
      <Card className="w-full p-8 text-center">
        <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-lg border border-hairline bg-subtle text-inkSecondary">
          <Bot className="h-5 w-5" />
        </div>
        <div className="mt-4 flex items-center justify-center">
          <Badge tone="amber" dot>
            {isFA ? 'به‌زودی' : 'Coming Soon'}
          </Badge>
        </div>
        <h1 className="mt-3 text-lg font-semibold text-ink">
          {isFA ? 'بخش ربات — به‌زودی' : 'Bot Integration — Coming Soon'}
        </h1>
        <p className="mx-auto mt-2 max-w-sm text-[13px] text-inkMuted">
          {isFA
            ? 'بکاپ تلگرام همچنان در تنظیمات در دسترس است.'
            : 'Telegram backups remain available in Settings.'}
        </p>
      </Card>
    </div>
  );
}
