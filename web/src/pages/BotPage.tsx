import { Bot, Sparkles } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import { Badge, Card } from '../components/ui/Primitives';

export function BotPage() {
  const { lang } = useI18n();
  const isFA = lang === 'fa';

  return (
    <div className="mx-auto flex min-h-[60vh] max-w-2xl items-center justify-center px-2 py-8">
      <Card className="w-full p-8 text-center sm:p-10">
        <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-[22px] bg-accent/15 text-accent shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_12px_30px_-10px_var(--accent)]">
          <Bot className="h-8 w-8" />
        </div>
        <div className="mt-5 flex items-center justify-center">
          <Badge tone="sky">
            <Sparkles className="mr-1 inline h-3 w-3" />
            {isFA ? 'به‌زودی' : 'Coming Soon'}
          </Badge>
        </div>
        <h1 className="mt-4 text-xl font-semibold tracking-[-0.025em] text-ink sm:text-2xl">
          {isFA ? 'بخش ربات — به‌زودی' : 'Bot Integration — Coming Soon'}
        </h1>
        <p className="mx-auto mt-3 max-w-md text-sm leading-relaxed text-inkSecondary">
          {isFA
            ? 'یکپارچه‌سازی اختصاصی ربات برای فروش، مدیریت کاربران و خودکارسازی در نسخه‌های آینده MixGate اضافه خواهد شد. تنظیمات بکاپ شبانه تلگرام همچنان در بخش تنظیمات در دسترس است.'
            : 'Dedicated bot integration for automated provisioning, user management, and sales workflows is planned for an upcoming release. Existing Telegram nightly backup settings remain available in Settings.'}
        </p>
      </Card>
    </div>
  );
}
