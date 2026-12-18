import { Layers } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import { Badge, Card } from '../components/ui/Primitives';

interface PlaceholderPageProps {
  title: string;
  phase: string;
  description: string;
  highlights: string[];
}

export function PlaceholderPage({ title, phase, description, highlights }: PlaceholderPageProps) {
  const { t } = useI18n();
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{title}</h1>
          <p className="mt-0.5 text-xs text-inkMuted">{description}</p>
        </div>
        <Badge tone="emerald">{phase}</Badge>
      </div>

      <Card className="p-5">
        <div className="flex items-start gap-3.5">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
            <Layers className="h-5 w-5" />
          </div>
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-ink">{t.placeholder.capabilities}</h2>
            <ul className="grid gap-2 sm:grid-cols-2">
              {highlights.map((item) => (
                <li
                  key={item}
                  className="flex items-center gap-2 rounded-md border border-hairline bg-subtle px-3 py-2 text-xs text-inkSecondary"
                >
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </Card>
    </div>
  );
}
