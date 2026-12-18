import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown, Search } from 'lucide-react';
import { cn } from '../../lib/utils';

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  rightSlot?: React.ReactNode;
}

interface FloatingPosition {
  top?: number;
  bottom?: number;
  left: number;
  width: number;
  maxHeight: number;
  placedAbove: boolean;
}

function computeFloatingPosition(rect: DOMRect, estimatedHeight = 260): FloatingPosition {
  const gap = 6;
  const padding = 10;
  const viewportH = window.innerHeight;
  const viewportW = window.innerWidth;
  const spaceBelow = viewportH - rect.bottom - gap - padding;
  const spaceAbove = rect.top - gap - padding;
  const placedAbove = spaceBelow < Math.min(estimatedHeight, 200) && spaceAbove > spaceBelow;
  const width = Math.min(Math.max(rect.width, 160), viewportW - padding * 2);
  let left = rect.left;
  if (left + width > viewportW - padding) {
    left = Math.max(padding, viewportW - padding - width);
  }
  if (left < padding) {
    left = padding;
  }

  if (placedAbove) {
    return {
      bottom: viewportH - rect.top + gap,
      left,
      width,
      maxHeight: Math.max(120, Math.min(280, spaceAbove)),
      placedAbove: true,
    };
  }
  return {
    top: rect.bottom + gap,
    left,
    width,
    maxHeight: Math.max(120, Math.min(280, spaceBelow)),
    placedAbove: false,
  };
}

interface SelectProps {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
}

export function Select({
  value,
  onChange,
  options,
  placeholder = '--',
  disabled = false,
  className,
}: SelectProps) {
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(0);
  const [pos, setPos] = useState<FloatingPosition | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const selected = useMemo(
    () => options.find((o) => o.value === value) ?? null,
    [options, value],
  );

  const updatePosition = useCallback(() => {
    if (!triggerRef.current) return;
    const rect = triggerRef.current.getBoundingClientRect();
    setPos(computeFloatingPosition(rect, Math.min(260, options.length * 40 + 16)));
  }, [options.length]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        containerRef.current &&
        !containerRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    const onReposition = () => updatePosition();
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('scroll', onReposition, true);
    window.addEventListener('resize', onReposition);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('scroll', onReposition, true);
      window.removeEventListener('resize', onReposition);
    };
  }, [open, updatePosition]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (disabled) return;
    if (!open && (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown')) {
      e.preventDefault();
      const idx = Math.max(0, options.findIndex((o) => o.value === value));
      setHighlight(idx);
      setOpen(true);
      return;
    }
    if (!open) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpen(false);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setHighlight((h) => (h + 1) % Math.max(1, options.length));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setHighlight((h) => (h - 1 + options.length) % Math.max(1, options.length));
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const opt = options[highlight];
      if (opt) {
        onChange(opt.value);
        setOpen(false);
      }
    }
  };

  return (
    <div ref={containerRef} className={cn('relative', className)}>
      <button
        ref={triggerRef}
        type="button"
        disabled={disabled}
        onClick={() => {
          if (disabled) return;
          setHighlight(Math.max(0, options.findIndex((o) => o.value === value)));
          setOpen((prev) => !prev);
        }}
        onKeyDown={handleKeyDown}
        aria-haspopup="listbox"
        aria-expanded={open}
        className={cn(
          'flex w-full items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-3 py-1.5 text-start text-sm text-ink transition-colors hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/30 disabled:cursor-not-allowed disabled:opacity-50',
          open && 'border-accent ring-1 ring-accent/30',
        )}
      >
        <span className="flex min-w-0 items-center gap-2 truncate">
          {selected?.icon}
          <span className={cn('truncate', !selected && 'text-inkMuted')}>
            {selected ? selected.label : placeholder}
          </span>
        </span>
        <ChevronDown
          className={cn('h-4 w-4 shrink-0 text-inkMuted transition-transform', open && 'rotate-180')}
        />
      </button>

      {open &&
        pos &&
        createPortal(
          <div
            ref={menuRef}
            role="listbox"
            style={{
              position: 'fixed',
              top: pos.top,
              bottom: pos.bottom,
              left: pos.left,
              width: pos.width,
              maxHeight: pos.maxHeight,
            }}
            className="z-[9999] overflow-y-auto rounded-lg border border-hairline bg-elevated p-1 shadow-2xl shadow-black/40"
          >
            {options.map((opt, idx) => {
              const isSelected = opt.value === value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  onMouseEnter={() => setHighlight(idx)}
                  onClick={() => {
                    onChange(opt.value);
                    setOpen(false);
                  }}
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-start text-xs transition-colors',
                    idx === highlight ? 'bg-subtle text-ink' : 'text-inkSecondary',
                    isSelected && 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
                  )}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    {opt.icon}
                    <span className="min-w-0">
                      <span className="block truncate font-medium">{opt.label}</span>
                      {opt.description && (
                        <span className="block truncate text-[11px] text-inkMuted">
                          {opt.description}
                        </span>
                      )}
                    </span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    {opt.rightSlot}
                    {isSelected && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-500" />}
                  </span>
                </button>
              );
            })}
          </div>,
          document.body,
        )}
    </div>
  );
}

interface ComboboxProps {
  value: string;
  onChange: (value: string) => void;
  onSelectOption?: (value: string) => void;
  onOpenChange?: (open: boolean) => void;
  options: SelectOption[];
  placeholder?: string;
  allowCustom?: boolean;
  disabled?: boolean;
  dir?: 'ltr' | 'rtl';
  className?: string;
}

export function Combobox({
  value,
  onChange,
  onSelectOption,
  onOpenChange,
  options,
  placeholder = '',
  allowCustom = true,
  disabled = false,
  dir,
  className,
}: ComboboxProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [pos, setPos] = useState<FloatingPosition | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerWrapRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const setOpenState = useCallback(
    (next: boolean) => {
      setOpen(next);
      onOpenChange?.(next);
    },
    [onOpenChange],
  );

  const updatePosition = useCallback(() => {
    if (!triggerWrapRef.current) return;
    const rect = triggerWrapRef.current.getBoundingClientRect();
    setPos(computeFloatingPosition(rect, 280));
  }, []);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, updatePosition, options.length]);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        containerRef.current &&
        !containerRef.current.contains(target) &&
        (!menuRef.current || !menuRef.current.contains(target))
      ) {
        setOpenState(false);
      }
    };
    const onReposition = () => updatePosition();
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('scroll', onReposition, true);
    window.addEventListener('resize', onReposition);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('scroll', onReposition, true);
      window.removeEventListener('resize', onReposition);
    };
  }, [open, setOpenState, updatePosition]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (o) =>
        o.label.toLowerCase().includes(q) ||
        o.value.toLowerCase().includes(q) ||
        (o.description && o.description.toLowerCase().includes(q)),
    );
  }, [options, query]);

  const currentLabel = useMemo(() => {
    const match = options.find((o) => o.value === value);
    return match ? match.label : value;
  }, [options, value]);

  return (
    <div ref={containerRef} className={cn('relative', className)}>
      <div ref={triggerWrapRef} className="relative">
        <input
          type="text"
          dir={dir}
          disabled={disabled}
          value={open ? query : currentLabel}
          placeholder={placeholder}
          onFocus={() => {
            setQuery(allowCustom ? value : '');
            setOpenState(true);
          }}
          onChange={(e) => {
            setQuery(e.target.value);
            if (allowCustom) {
              onChange(e.target.value);
            }
            if (!open) setOpenState(true);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              setOpenState(false);
            } else if (e.key === 'Enter' && open) {
              e.preventDefault();
              if (filtered.length > 0 && !allowCustom) {
                onChange(filtered[0].value);
                onSelectOption?.(filtered[0].value);
              }
              setOpenState(false);
            }
          }}
          className="w-full rounded-md border border-hairline bg-subtle pe-8 ps-3 py-1.5 font-mono text-xs text-ink placeholder:text-inkMuted transition-colors hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/30 disabled:opacity-50"
        />
        <button
          type="button"
          tabIndex={-1}
          disabled={disabled}
          onClick={() => {
            if (disabled) return;
            setQuery(allowCustom ? value : '');
            setOpenState(!open);
          }}
          className="absolute end-1.5 top-1.5 rounded p-0.5 text-inkMuted hover:text-ink"
        >
          <ChevronDown className={cn('h-4 w-4 transition-transform', open && 'rotate-180')} />
        </button>
      </div>

      {open &&
        pos &&
        createPortal(
          <div
            ref={menuRef}
            style={{
              position: 'fixed',
              top: pos.top,
              bottom: pos.bottom,
              left: pos.left,
              width: pos.width,
              maxHeight: pos.maxHeight,
            }}
            className="z-[9999] overflow-y-auto rounded-lg border border-hairline bg-elevated p-1 shadow-2xl shadow-black/40"
          >
            {!allowCustom && (
              <div className="mb-1 flex items-center gap-1.5 border-b border-hairline px-2 py-1 text-[11px] text-inkMuted">
                <Search className="h-3 w-3" />
                <span>{filtered.length}</span>
              </div>
            )}
            {filtered.map((opt) => {
              const isSelected = opt.value === value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => {
                    onChange(opt.value);
                    onSelectOption?.(opt.value);
                    setOpenState(false);
                  }}
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-start text-xs transition-colors hover:bg-subtle',
                    isSelected ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400' : 'text-inkSecondary',
                  )}
                >
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono font-medium">{opt.label}</span>
                    {opt.description && (
                      <span className="block truncate text-[11px] text-inkMuted">
                        {opt.description}
                      </span>
                    )}
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    {opt.rightSlot}
                    {isSelected && <Check className="h-3.5 w-3.5 shrink-0 text-emerald-500" />}
                  </span>
                </button>
              );
            })}
            {filtered.length === 0 && (
              <div className="px-3 py-2 font-mono text-xs text-inkMuted">
                {allowCustom ? value || placeholder : '--'}
              </div>
            )}
          </div>,
          document.body,
        )}
    </div>
  );
}
