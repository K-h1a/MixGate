import React from 'react';
import { X } from 'lucide-react';
import { cn } from '../../lib/utils';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}

export function Button({
  variant = 'primary',
  size = 'md',
  className,
  ...props
}: ButtonProps) {
  const variants = {
    primary: 'border border-transparent bg-accent text-accentFg hover:bg-accentHover',
    secondary: 'border border-hairline bg-surface text-ink hover:border-hairlineHover hover:bg-subtle',
    danger: 'border border-transparent bg-bad text-white hover:opacity-90',
    ghost: 'border border-transparent bg-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
  };
  const sizes = {
    sm: 'h-8 px-3 text-xs',
    md: 'h-9 px-3.5 text-[13px]',
  };
  return (
    <button
      className={cn(
        'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg font-medium transition-colors duration-150 active:translate-y-px disabled:cursor-not-allowed disabled:opacity-45',
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('glass-card rounded-xl', className)} {...props} />;
}

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'h-9 w-full rounded-lg border border-hairline bg-inset px-3 text-[13px] text-ink placeholder:text-inkMuted transition-colors duration-150 hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:opacity-50',
        className,
      )}
      {...props}
    />
  );
}

interface UnitInputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  unit: string;
}

export function UnitInput({ unit, className, ...props }: UnitInputProps) {
  return (
    <div className="relative flex items-center">
      <Input className={cn('pe-14 font-mono', className)} {...props} />
      <span
        dir="ltr"
        className="pointer-events-none absolute end-2 rounded-md border border-hairline bg-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-inkMuted"
      >
        {unit}
      </span>
    </div>
  );
}

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: 'emerald' | 'amber' | 'rose' | 'sky' | 'blue' | 'indigo' | 'neutral' | 'slate';
  dot?: boolean;
}

export function Badge({ tone = 'neutral', dot = false, className, children, ...props }: BadgeProps) {
  const tones = {
    emerald: 'border-ok/25 bg-ok/10 text-[#15803d] dark:text-[#4ade80]',
    amber: 'border-warn/30 bg-warn/10 text-[#b45309] dark:text-[#fbbf24]',
    rose: 'border-bad/25 bg-bad/10 text-[#b91c1c] dark:text-[#f87171]',
    sky: 'border-hairline bg-subtle text-ink',
    blue: 'border-hairline bg-subtle text-ink',
    indigo: 'border-hairline bg-subtle text-ink',
    neutral: 'border-hairline bg-subtle text-inkSecondary',
    slate: 'border-hairline bg-subtle text-inkSecondary',
  };
  const dots = {
    emerald: 'bg-ok',
    amber: 'bg-warn',
    rose: 'bg-bad',
    sky: 'bg-inkSecondary',
    blue: 'bg-inkSecondary',
    indigo: 'bg-inkSecondary',
    neutral: 'bg-inkMuted',
    slate: 'bg-inkMuted',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-4',
        tones[tone],
        className,
      )}
      {...props}
    >
      {dot && <span className={cn('status-dot', dots[tone])} />}
      {children}
    </span>
  );
}

export function StatusDot({ tone, className }: { tone: 'ok' | 'warn' | 'bad' | 'muted'; className?: string }) {
  const map = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-inkMuted' };
  return <span className={cn('status-dot', map[tone], className)} />;
}

interface ModalProps {
  open: boolean;
  title: string;
  headerExtra?: React.ReactNode;
  subHeader?: React.ReactNode;
  footer?: React.ReactNode;
  onClose: () => void;
  size?: 'md' | 'lg' | '3xl' | 'xl';
  fixedHeight?: boolean;
  noBodyPadding?: boolean;
  children: React.ReactNode;
}

export function Modal({
  open,
  title,
  headerExtra,
  subHeader,
  footer,
  onClose,
  size = 'md',
  fixedHeight = false,
  noBodyPadding = false,
  children,
}: ModalProps) {
  if (!open) return null;
  const widths = {
    md: 'max-w-xl',
    lg: 'max-w-2xl',
    '3xl': 'max-w-3xl',
    xl: 'max-w-4xl',
  };
  return (
    <div className="backdrop-fade fixed inset-0 z-50 flex items-center justify-center bg-[var(--overlay)] p-3 sm:p-4">
      <div
        className={cn(
          'glass-modal flex w-[calc(100vw-24px)] flex-col overflow-hidden rounded-xl sm:w-full',
          fixedHeight ? 'h-[min(86dvh,760px)]' : 'max-h-[90dvh]',
          widths[size],
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-hairline px-4 py-3 sm:px-5">
          <div className="flex min-w-0 items-center gap-2">
            <h3 className="truncate text-sm font-semibold text-ink">{title}</h3>
            {headerExtra}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-inkMuted transition-colors hover:bg-subtle hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {subHeader && (
          <div className="shrink-0 overflow-x-auto border-b border-hairline">{subHeader}</div>
        )}
        <div
          className={cn(
            'min-h-0 flex-1 overflow-y-auto overflow-x-hidden',
            !noBodyPadding && 'px-4 py-4 sm:px-5 sm:py-5',
          )}
        >
          {children}
        </div>
        {footer && (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-hairline px-4 py-3 sm:px-5">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
