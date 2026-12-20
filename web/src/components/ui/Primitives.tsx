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
    primary:
      'bg-accent bg-accent-lit hover:bg-accentHover text-white border border-white/20 shadow-[0_6px_18px_-4px_rgba(10,132,255,0.45),inset_0_1px_0_rgba(255,255,255,0.32)] active:scale-[0.98]',
    secondary:
      'glass-pill hover:bg-elevated text-ink hover:border-hairlineHover active:scale-[0.98]',
    danger:
      'bg-[#ff3b30] dark:bg-[#ff453a] bg-accent-lit hover:opacity-90 text-white border border-white/20 shadow-[0_6px_16px_rgba(255,59,48,0.26),inset_0_1px_0_rgba(255,255,255,0.24)] active:scale-[0.98]',
    ghost:
      'bg-transparent hover:bg-subtle text-inkMuted hover:text-ink border border-transparent active:scale-[0.98]',
  };
  const sizes = {
    sm: 'h-8 px-3.5 text-xs',
    md: 'h-9 px-4 text-[13px]',
  };
  return (
    <button
      className={cn(
        'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-full font-medium tracking-tight transition-all duration-200 ease-apple disabled:opacity-45 disabled:cursor-not-allowed',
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
        'glass-card rounded-[20px]',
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
        'w-full rounded-[12px] border border-hairline bg-inset px-3.5 py-2 text-[13px] text-ink placeholder:text-inkMuted transition-all duration-200 ease-apple hover:border-hairlineHover focus:border-accent focus:bg-elevated focus:outline-none focus:ring-2 focus:ring-accent/25 disabled:opacity-50',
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
        className="pointer-events-none absolute end-2 rounded-full border border-hairline bg-panel px-2 py-0.5 font-mono text-[10px] font-medium text-inkMuted"
      >
        {unit}
      </span>
    </div>
  );
}

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: 'emerald' | 'amber' | 'rose' | 'sky' | 'blue' | 'indigo' | 'neutral' | 'slate';
}

export function Badge({ tone = 'neutral', className, ...props }: BadgeProps) {
  const tones = {
    emerald:
      'bg-[#34c759]/12 dark:bg-[#30d158]/14 text-[#1e8e3e] dark:text-[#30d158] border-[#34c759]/25',
    amber:
      'bg-[#ff9500]/12 dark:bg-[#ff9f0a]/14 text-[#b25e00] dark:text-[#ff9f0a] border-[#ff9500]/25',
    rose:
      'bg-[#ff3b30]/12 dark:bg-[#ff453a]/14 text-[#c92a2a] dark:text-[#ff453a] border-[#ff3b30]/25',
    sky:
      'bg-[#007aff]/12 dark:bg-[#0a84ff]/15 text-[#0066d6] dark:text-[#409cff] border-[#007aff]/25',
    blue:
      'bg-[#007aff]/12 dark:bg-[#0a84ff]/15 text-[#0066d6] dark:text-[#409cff] border-[#007aff]/25',
    indigo:
      'bg-[#5856d6]/12 dark:bg-[#5e5ce6]/16 text-[#4745b8] dark:text-[#8b89ff] border-[#5856d6]/25',
    neutral: 'bg-subtle text-inkSecondary border-hairline',
    slate: 'bg-subtle text-inkSecondary border-hairline',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-tight',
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
    <div className="backdrop-fade fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-3 backdrop-blur-[10px] sm:p-4">
      <div
        className={cn(
          'glass-modal flex w-[calc(100vw-24px)] flex-col overflow-hidden rounded-[22px] sm:w-full sm:rounded-[24px]',
          fixedHeight ? 'h-[min(86dvh,760px)]' : 'max-h-[90dvh]',
          widths[size],
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-2.5 border-b border-divider px-4 py-3.5 sm:gap-3 sm:px-6 sm:py-4">
          <div className="flex min-w-0 items-center gap-2 sm:gap-2.5">
            <h3 className="truncate text-[15px] font-semibold tracking-[-0.02em] text-ink sm:text-[16px]">{title}</h3>
            {headerExtra}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-subtle text-inkMuted transition-colors hover:bg-hairline hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {subHeader && (
          <div className="shrink-0 overflow-x-auto border-b border-divider">
            {subHeader}
          </div>
        )}
        <div className={cn('min-h-0 flex-1 overflow-y-auto overflow-x-hidden', !noBodyPadding && 'px-4 py-4 sm:px-6 sm:py-5')}>
          {children}
        </div>
        {footer && (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-divider px-4 py-3 sm:gap-2.5 sm:px-6 sm:py-3.5">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
