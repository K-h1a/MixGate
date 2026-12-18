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
    primary: 'bg-accent hover:bg-accentHover text-white border border-emerald-600/20',
    secondary: 'bg-subtle hover:bg-hairline text-ink border border-hairline hover:border-hairlineHover',
    danger: 'bg-rose-600 hover:bg-rose-500 text-white border border-rose-600/30',
    ghost: 'bg-transparent hover:bg-subtle text-inkMuted hover:text-ink border border-transparent',
  };
  const sizes = {
    sm: 'px-2.5 py-1.5 text-xs',
    md: 'px-3.5 py-2 text-sm',
  };
  return (
    <button
      className={cn(
        'inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        'rounded-lg border border-hairline bg-surface transition-colors',
        className,
      )}
      {...props}
    />
  );
}

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'w-full rounded-md border border-hairline bg-subtle px-3 py-1.5 text-sm text-ink placeholder:text-inkMuted transition-colors hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/30 disabled:opacity-50',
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
        className="pointer-events-none absolute end-2 rounded border border-hairline bg-panel px-1.5 py-0.5 font-mono text-[10px] font-medium text-inkMuted"
      >
        {unit}
      </span>
    </div>
  );
}

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: 'emerald' | 'amber' | 'rose' | 'sky' | 'neutral' | 'slate';
}

export function Badge({ tone = 'neutral', className, ...props }: BadgeProps) {
  const tones = {
    emerald: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/25',
    amber: 'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/25',
    rose: 'bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/25',
    sky: 'bg-sky-500/10 text-sky-700 dark:text-sky-400 border-sky-500/25',
    neutral: 'bg-subtle text-inkSecondary border-hairline',
    slate: 'bg-subtle text-inkSecondary border-hairline',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-medium',
        tones[tone],
        className,
      )}
      {...props}
    />
  );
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
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[2px]">
      <div
        className={cn(
          'flex w-full flex-col overflow-hidden rounded-xl border border-hairline bg-elevated shadow-2xl shadow-black/30',
          fixedHeight ? 'h-[82vh] max-h-[760px]' : 'max-h-[88vh]',
          widths[size],
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-hairline bg-panel px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-2.5">
            <h3 className="truncate text-sm font-semibold text-ink">{title}</h3>
            {headerExtra}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-inkMuted transition-colors hover:bg-subtle hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {subHeader && (
          <div className="shrink-0 border-b border-hairline bg-panel">
            {subHeader}
          </div>
        )}
        <div className={cn('min-h-0 flex-1 overflow-y-auto', !noBodyPadding && 'px-5 py-4')}>
          {children}
        </div>
        {footer && (
          <div className="flex shrink-0 items-center justify-end gap-2 border-t border-hairline bg-panel px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
