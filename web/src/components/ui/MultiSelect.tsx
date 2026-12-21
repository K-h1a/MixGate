import React, { useState } from 'react';
import { Check, Plus, X } from 'lucide-react';
import { cn } from '../../lib/utils';

interface MultiSelectProps {
  values: string[];
  onChange: (values: string[]) => void;
  options: { value: string; label: string }[];
  className?: string;
}

export function MultiSelect({ values, onChange, options, className }: MultiSelectProps) {
  const toggle = (val: string) => {
    if (values.includes(val)) {
      onChange(values.filter((v) => v !== val));
    } else {
      onChange([...values, val]);
    }
  };

  return (
    <div className={cn('flex flex-wrap gap-1.5', className)}>
      {options.map((opt) => {
        const active = values.includes(opt.value);
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => toggle(opt.value)}
            className={cn(
              'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors',
              active
                ? 'border-accent/40 bg-accent/10 text-ink'
                : 'border-hairline bg-subtle text-inkMuted hover:border-hairlineHover hover:text-ink',
            )}
          >
            {active && <Check className="h-3 w-3 text-accent" />}
            <span>{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
}

interface TagChipsProps {
  values: string[];
  onChange: (values: string[]) => void;
  placeholder?: string;
  dir?: 'ltr' | 'rtl';
  className?: string;
  draft?: string;
  onDraftChange?: (draft: string) => void;
}

export function TagChips({
  values,
  onChange,
  placeholder = 'Add value...',
  dir = 'ltr',
  className,
  draft: controlledDraft,
  onDraftChange,
}: TagChipsProps) {
  const [localDraft, setLocalDraft] = useState('');
  const draft = controlledDraft ?? localDraft;
  const setDraft = onDraftChange ?? setLocalDraft;

  const commitDraft = () => {
    const parts = draft
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (parts.length === 0) return;
    const next = [...values];
    for (const p of parts) {
      if (!next.includes(p)) {
        next.push(p);
      }
    }
    onChange(next);
    setDraft('');
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',' || e.key === ' ') {
      e.preventDefault();
      commitDraft();
    } else if (e.key === 'Backspace' && draft === '' && values.length > 0) {
      onChange(values.slice(0, -1));
    }
  };

  return (
    <div
      className={cn(
        'rounded-lg border border-hairline bg-inset p-1.5 transition-colors hover:border-hairlineHover focus-within:border-accent focus-within:ring-1 focus-within:ring-accent',
        className,
      )}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        {values.map((tag) => (
          <span
            key={tag}
            dir={dir}
            className="inline-flex items-center gap-1 rounded-md border border-hairline bg-subtle px-2 py-0.5 font-mono text-xs text-ink"
          >
            <span>{tag}</span>
            <button
              type="button"
              onClick={() => onChange(values.filter((v) => v !== tag))}
              className="text-inkMuted hover:text-ink"
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
        <div className="flex min-w-[140px] flex-1 items-center gap-1">
          <input
            type="text"
            dir={dir}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={handleKeyDown}
            onBlur={commitDraft}
            placeholder={placeholder}
            className="w-full bg-transparent px-1 py-0.5 font-mono text-xs text-ink placeholder:text-inkMuted focus:outline-none"
          />
          <button
            type="button"
            disabled={!draft.trim()}
            onClick={commitDraft}
            className="inline-flex shrink-0 items-center gap-1 rounded-md border border-hairline bg-surface px-1.5 py-0.5 text-[11px] font-medium text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Plus className="h-3 w-3" />
          </button>
        </div>
      </div>
    </div>
  );
}
