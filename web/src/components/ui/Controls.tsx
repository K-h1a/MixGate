import React, { useState } from 'react';
import { Check, ChevronDown } from 'lucide-react';
import { cn } from '../../lib/utils';

interface CheckboxProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  disabled?: boolean;
  className?: string;
}

export function Checkbox({ checked, onChange, label, disabled = false, className }: CheckboxProps) {
  return (
    <label
      className={cn(
        'inline-flex cursor-pointer items-center gap-2 select-none',
        disabled && 'cursor-not-allowed opacity-50',
        className,
      )}
    >
      <button
        type="button"
        role="checkbox"
        aria-checked={checked}
        disabled={disabled}
        onClick={(e) => {
          e.stopPropagation();
          if (!disabled) onChange(!checked);
        }}
        className={cn(
          'flex h-4 w-4 shrink-0 items-center justify-center rounded-[5px] border transition-all duration-200 ease-apple focus:outline-none focus:ring-2 focus:ring-accent/30',
          checked
            ? 'border-accent bg-accent text-white shadow-[0_2px_6px_rgba(10,132,255,0.35)]'
            : 'border-hairlineHover bg-subtle hover:border-accent/60',
        )}
      >
        {checked && <Check className="h-3 w-3 stroke-[2.75]" />}
      </button>
      {label && <span className="text-xs font-medium text-ink">{label}</span>}
    </label>
  );
}

interface SwitchProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
}

export function Switch({ checked, onChange, label, description, disabled = false }: SwitchProps) {
  return (
    <label
      className={cn(
        'inline-flex cursor-pointer items-center gap-2.5 select-none',
        disabled && 'cursor-not-allowed opacity-50',
      )}
    >
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => !disabled && onChange(!checked)}
        className={cn(
          'relative inline-flex h-6 w-10 shrink-0 items-center rounded-full border transition-all duration-200 ease-apple focus:outline-none focus:ring-2 focus:ring-accent/30',
          checked
            ? 'border-transparent bg-[#34c759] dark:bg-[#30d158] shadow-[inset_0_1px_2px_rgba(0,0,0,0.12)]'
            : 'border-hairline bg-subtle',
        )}
      >
        <span
          className={cn(
            'inline-block h-4.5 w-4.5 h-[18px] w-[18px] rounded-full bg-white shadow-[0_2px_6px_rgba(0,0,0,0.22)] transition-transform duration-200 ease-apple',
            checked ? 'translate-x-[19px] rtl:-translate-x-[19px]' : 'translate-x-[2px] rtl:-translate-x-[2px]',
          )}
        />
      </button>
      {(label || description) && (
        <span className="min-w-0">
          {label && <span className="block text-xs font-medium text-ink">{label}</span>}
          {description && <span className="block text-[11px] text-inkMuted">{description}</span>}
        </span>
      )}
    </label>
  );
}

interface SegmentedOption<T extends string = string> {
  value: T;
  label: React.ReactNode;
}

interface SegmentedControlProps<T extends string = string> {
  value: T;
  onChange: (value: T) => void;
  options: SegmentedOption<T>[];
  className?: string;
}

export function SegmentedControl<T extends string = string>({
  value,
  onChange,
  options,
  className,
}: SegmentedControlProps<T>) {
  return (
    <div
      className={cn(
        'glass-pill inline-flex flex-wrap items-center gap-0.5 rounded-full p-[3px]',
        className,
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => onChange(opt.value)}
            className={cn(
              'rounded-full px-3.5 py-1.5 text-xs font-medium transition-all duration-200 ease-apple active:scale-[0.98]',
              active
                ? 'bg-accent bg-accent-lit text-white shadow-[0_4px_14px_-2px_rgba(10,132,255,0.45),inset_0_1px_0_rgba(255,255,255,0.3)]'
                : 'text-inkMuted hover:bg-subtle hover:text-ink',
            )}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

interface AccordionProps {
  title: string;
  badge?: string;
  defaultOpen?: boolean;
  children: React.ReactNode;
}

export function Accordion({ title, badge, defaultOpen = false, children }: AccordionProps) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="overflow-hidden rounded-[18px] border border-hairline bg-subtle/60">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between px-4 py-3 text-start text-xs font-semibold text-ink transition-colors hover:bg-subtle"
      >
        <span className="flex items-center gap-2">
          <span>{title}</span>
          {badge && (
            <span className="rounded-full border border-hairline bg-panel px-2 py-0.5 font-mono text-[10px] font-medium text-inkMuted">
              {badge}
            </span>
          )}
        </span>
        <ChevronDown
          className={cn('h-4 w-4 text-inkMuted transition-transform duration-200 ease-apple', open && 'rotate-180')}
        />
      </button>
      {open && <div className="space-y-3 border-t border-hairline p-4">{children}</div>}
    </div>
  );
}
