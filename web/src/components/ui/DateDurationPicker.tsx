import { useEffect, useMemo, useRef, useState } from 'react';
import { Calendar, ChevronLeft, ChevronRight, X } from 'lucide-react';
import { cn } from '../../lib/utils';
import { useI18n } from '../../i18n/I18nContext';

interface DateDurationPickerProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  showPresets?: boolean;
  className?: string;
}

const PRESET_DAYS = [7, 30, 90, 180, 365];

function formatDateISO(d: Date): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function parseDateISO(val: string): Date | null {
  if (!val || !/^\d{4}-\d{2}-\d{2}$/.test(val)) return null;
  const [y, m, d] = val.split('-').map(Number);
  const dt = new Date(y, m - 1, d);
  if (Number.isNaN(dt.getTime())) return null;
  return dt;
}

function addDaysFromToday(days: number): string {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() + days);
  return formatDateISO(d);
}

function diffDaysFromToday(val: string): number | null {
  const dt = parseDateISO(val);
  if (!dt) return null;
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return Math.round((dt.getTime() - today.getTime()) / 86400000);
}

const WEEKDAYS_EN = ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'];
const MONTHS_EN = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];

export function DateDurationPicker({
  value,
  onChange,
  placeholder,
  disabled = false,
  showPresets = true,
  className,
}: DateDurationPickerProps) {
  const { lang } = useI18n();
  const isFa = lang === 'fa';
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  const selectedDate = useMemo(() => parseDateISO(value), [value]);
  const [viewYear, setViewYear] = useState(() => (selectedDate ?? new Date()).getFullYear());
  const [viewMonth, setViewMonth] = useState(() => (selectedDate ?? new Date()).getMonth());

  useEffect(() => {
    if (selectedDate) {
      setViewYear(selectedDate.getFullYear());
      setViewMonth(selectedDate.getMonth());
    }
  }, [selectedDate]);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onOutside);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onOutside);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const calendarDays = useMemo(() => {
    const first = new Date(viewYear, viewMonth, 1);
    const startWeekday = first.getDay();
    const daysInMonth = new Date(viewYear, viewMonth + 1, 0).getDate();
    const cells: (number | null)[] = [];
    for (let i = 0; i < startWeekday; i++) cells.push(null);
    for (let d = 1; d <= daysInMonth; d++) cells.push(d);
    return cells;
  }, [viewYear, viewMonth]);

  const todayISO = useMemo(() => formatDateISO(new Date()), []);
  const activeDiff = useMemo(() => diffDaysFromToday(value), [value]);

  const prevMonth = () => {
    if (viewMonth === 0) {
      setViewMonth(11);
      setViewYear((y) => y - 1);
    } else {
      setViewMonth((m) => m - 1);
    }
  };

  const nextMonth = () => {
    if (viewMonth === 11) {
      setViewMonth(0);
      setViewYear((y) => y + 1);
    } else {
      setViewMonth((m) => m + 1);
    }
  };

  const unlimitedLabel = isFa ? 'نامحدود' : 'Unlimited';

  return (
    <div ref={rootRef} className={cn('relative space-y-1.5', className)}>
      {showPresets && (
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            disabled={disabled}
            onClick={() => onChange('')}
            className={cn(
              'rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors',
              !value
                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                : 'border-hairline bg-subtle text-inkMuted hover:border-hairlineHover hover:text-ink',
            )}
          >
            {unlimitedLabel}
          </button>
          {PRESET_DAYS.map((d) => {
            const isActive = activeDiff === d;
            return (
              <button
                key={d}
                type="button"
                disabled={disabled}
                onClick={() => onChange(addDaysFromToday(d))}
                dir="ltr"
                className={cn(
                  'rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium transition-colors',
                  isActive
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                    : 'border-hairline bg-subtle text-inkMuted hover:border-hairlineHover hover:text-ink',
                )}
              >
                +{d}d
              </button>
            );
          })}
        </div>
      )}

      <div className="relative flex items-center">
        <button
          type="button"
          disabled={disabled}
          onClick={() => !disabled && setOpen((o) => !o)}
          className={cn(
            'flex w-full items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-3 py-1.5 text-sm transition-colors hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/30 disabled:cursor-not-allowed disabled:opacity-50',
          )}
        >
          <span className="flex items-center gap-2 truncate">
            <Calendar className="h-3.5 w-3.5 shrink-0 text-inkMuted" />
            {value ? (
              <span dir="ltr" className="font-mono text-xs text-ink">
                {value}
                {activeDiff !== null && (
                  <span className="ms-1.5 text-[11px] text-inkMuted">
                    ({activeDiff >= 0 ? `+${activeDiff}d` : `${activeDiff}d`})
                  </span>
                )}
              </span>
            ) : (
              <span className="text-xs text-inkMuted">{placeholder ?? unlimitedLabel}</span>
            )}
          </span>
          {value && !disabled && (
            <span
              role="button"
              tabIndex={-1}
              onClick={(e) => {
                e.stopPropagation();
                onChange('');
              }}
              className="rounded p-0.5 text-inkMuted hover:bg-panel hover:text-ink"
            >
              <X className="h-3 w-3" />
            </span>
          )}
        </button>
      </div>

      {open && !disabled && (
        <div
          dir="ltr"
          className="absolute start-0 z-50 mt-1 w-64 rounded-lg border border-hairline bg-elevated p-3 shadow-2xl shadow-black/40"
        >
          <div className="mb-2 flex items-center justify-between">
            <button
              type="button"
              onClick={prevMonth}
              className="rounded p-1 text-inkMuted hover:bg-subtle hover:text-ink"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <div className="text-xs font-semibold text-ink">
              {MONTHS_EN[viewMonth]} {viewYear}
            </div>
            <button
              type="button"
              onClick={nextMonth}
              className="rounded p-1 text-inkMuted hover:bg-subtle hover:text-ink"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>

          <div className="mb-1 grid grid-cols-7 gap-0.5 text-center text-[10px] font-medium text-inkMuted">
            {WEEKDAYS_EN.map((wd) => (
              <div key={wd} className="py-1">
                {wd}
              </div>
            ))}
          </div>

          <div className="grid grid-cols-7 gap-0.5">
            {calendarDays.map((day, idx) => {
              if (day === null) {
                return <div key={`empty-${idx}`} />;
              }
              const cellISO = formatDateISO(new Date(viewYear, viewMonth, day));
              const isSelected = cellISO === value;
              const isToday = cellISO === todayISO;
              return (
                <button
                  key={cellISO}
                  type="button"
                  onClick={() => {
                    onChange(cellISO);
                    setOpen(false);
                  }}
                  className={cn(
                    'flex h-7 w-7 items-center justify-center rounded-md font-mono text-xs transition-colors',
                    isSelected
                      ? 'bg-accent font-semibold text-white'
                      : isToday
                        ? 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                        : 'text-inkSecondary hover:bg-subtle hover:text-ink',
                  )}
                >
                  {day}
                </button>
              );
            })}
          </div>

          <div className="mt-2.5 flex items-center justify-between border-t border-hairline pt-2">
            <button
              type="button"
              onClick={() => {
                onChange('');
                setOpen(false);
              }}
              className="text-[11px] font-medium text-inkMuted hover:text-ink"
            >
              {unlimitedLabel}
            </button>
            <button
              type="button"
              onClick={() => {
                onChange(todayISO);
                setOpen(false);
              }}
              className="text-[11px] font-medium text-emerald-600 hover:underline dark:text-emerald-400"
            >
              {isFa ? 'امروز' : 'Today'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
