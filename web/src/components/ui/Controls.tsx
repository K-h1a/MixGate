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
          'flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/40',
          checked
            ? 'border-accent bg-accent text-accentFg'
            : 'border-hairlineHover bg-inset hover:border-inkMuted',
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
          'relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent/40',
          checked ? 'border-transparent bg-accent' : 'border-hairlineHover bg-subtle',
        )}
      >
        <span
          className={cn(
            'inline-block h-3.5 w-3.5 rounded-full transition-transform duration-150',
            checked
              ? 'translate-x-[18px] bg-accentFg rtl:-translate-x-[18px]'
              : 'translate-x-[2px] bg-inkMuted rtl:-translate-x-[2px]',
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
        'inline-flex max-w-full flex-wrap items-center gap-0.5 rounded-lg border border-hairline bg-inset p-0.5',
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
              'rounded-md px-3 py-1.5 text-xs font-medium transition-colors duration-150',
              active
                ? 'bg-elevated text-ink ring-1 ring-hairlineHover'
                : 'text-inkMuted hover:text-ink',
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

interface TabItem<T extends string = string> {
  id: T;
  label: React.ReactNode;
  icon?: React.ReactNode;
}

interface TabsProps<T extends string = string> {
  value: T;
  onChange: (value: T) => void;
  tabs: TabItem<T>[];
  className?: string;
}

export function Tabs<T extends string = string>({ value, onChange, tabs, className }: TabsProps<T>) {
  return (
    <div role="tablist" className={cn('no-scrollbar -mx-1 flex overflow-x-auto border-b border-hairline px-1', className)}>
      {tabs.map((tab) => {
        const active = tab.id === value;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.id)}
            className={cn(
              'relative inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap px-3 py-2.5 text-[13px] font-medium transition-colors duration-150',
              active ? 'text-ink' : 'text-inkMuted hover:text-ink',
            )}
          >
            {tab.icon}
            {tab.label}
            {active && <span className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-accent" />}
          </button>
        );
      })}
    </div>
  );
}

export function Accordion({ title, badge, defaultOpen = false, children }: AccordionProps) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="overflow-hidden rounded-xl border border-hairline bg-inset">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between px-4 py-3 text-start text-xs font-semibold text-ink transition-colors hover:bg-subtle"
      >
        <span className="flex items-center gap-2">
          <span>{title}</span>
          {badge && (
            <span className="rounded-md border border-hairline bg-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-inkMuted">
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
