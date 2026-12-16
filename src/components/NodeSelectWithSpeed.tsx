import React, { useEffect, useRef, useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";

export interface NodeSpeedOption {
  value: string;
  label: string;
  badge?: string;
  delay: number | null;
}

interface NodeSelectWithSpeedProps {
  options: NodeSpeedOption[];
  value: string;
  placeholder?: string;
  disabled?: boolean;
  onChange: (value: string) => void;
}

function delayPillClass(delay: number | null): string {
  if (delay === null || delay === undefined) return "delay-pill delay-none";
  if (delay <= 0) return "delay-pill delay-err";
  if (delay < 200) return "delay-pill delay-ok";
  if (delay < 500) return "delay-pill delay-warn";
  return "delay-pill delay-err";
}

function delayText(delay: number | null): string {
  if (delay === null || delay === undefined) return "-";
  if (delay <= 0) return "超时";
  return `${delay}`;
}

export const NodeSelectWithSpeed: React.FC<NodeSelectWithSpeedProps> = ({
  options,
  value,
  placeholder = "选择节点...",
  disabled = false,
  onChange,
}) => {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handleOutside);
    return () => document.removeEventListener("mousedown", handleOutside);
  }, [open]);

  const current = options.find((o) => o.value === value) || options[0] || null;

  return (
    <div
      className="node-picker"
      ref={rootRef}
      style={open ? { zIndex: 90 } : undefined}
    >
      <button
        type="button"
        className={`node-picker-btn ${open ? "open" : ""}`}
        disabled={disabled || options.length === 0}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="node-picker-label">
          {current ? current.label : placeholder}
        </span>
        <span className="node-picker-right">
          {current && (
            <span className={delayPillClass(current.delay)}>
              {delayText(current.delay)}
            </span>
          )}
          {open ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </span>
      </button>

      {open && options.length > 0 && (
        <div className="node-picker-menu">
          {options.map((opt) => {
            const active = opt.value === (current?.value ?? value);
            return (
              <button
                key={opt.value || "__auto__"}
                type="button"
                className={`node-picker-item ${active ? "active" : ""}`}
                onClick={() => {
                  setOpen(false);
                  onChange(opt.value);
                }}
              >
                <span className="node-picker-item-left">
                  <span className="node-picker-item-name">{opt.label}</span>
                  {opt.badge && (
                    <span className="node-picker-item-badge">{opt.badge}</span>
                  )}
                </span>
                <span className={delayPillClass(opt.delay)}>
                  {delayText(opt.delay)}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};
