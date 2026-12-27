import { useRef, useState } from "react";

interface CopyPromptProps {
  label: string;
  value: string;
  rows: number;
  buttonLabel: string;
}

/** Read-only prompt box with clipboard copy and selection fallback. */
export function CopyPrompt({ label, value, rows, buttonLabel }: CopyPromptProps) {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const [status, setStatus] = useState("");

  async function handleCopy() {
    const el = textareaRef.current;
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(value);
        setStatus("Copied. Paste it into your AI app.");
        return;
      } catch {
        // Fall through to manual select fallback.
      }
    }
    el?.focus();
    el?.select();
    setStatus("Use your device’s Copy command on the selected message.");
  }

  return (
    <div className="grid gap-2">
      <label className="grid gap-1 text-sm text-muted">
        {label}
        <textarea
          ref={textareaRef}
          readOnly
          rows={rows}
          value={value}
          className="field w-full font-mono text-xs"
        />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="btn" onClick={() => void handleCopy()}>
          {buttonLabel}
        </button>
        <span role="status" className="text-xs text-muted">
          {status}
        </span>
      </div>
    </div>
  );
}
