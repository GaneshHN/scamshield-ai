import React from "react";

export type AppView =
  | "analyzer"
  | "qr"
  | "recovery"
  | "intelligence"
  | "tactics"
  | "history";

interface HeaderProps {
  activeView: AppView;
  onSelectView: (view: AppView) => void;
  onNewCheck: () => void;
  historyCount: number;
}

/**
 * Top navigation header switching between Analyzer, Scam Tactics, and Recent Checks,
 * plus a one-click New Check reset action.
 */
export const Header: React.FC<HeaderProps> = ({
  activeView,
  onSelectView,
  onNewCheck,
  historyCount,
}) => {
  return (
    <header className="shrink-0 bg-[#0f1012] border-b border-white/10 px-4 sm:px-6 lg:px-8 py-4 lg:py-5">
      <div className="flex flex-wrap lg:grid lg:grid-cols-[240px_1fr_auto] items-center justify-between gap-4 lg:gap-8">
        {/* Zone 1: Single text element wordmark */}
        <button
          type="button"
          onClick={() => onSelectView("analyzer")}
          className="font-display font-extrabold text-xl tracking-[-0.04em] text-[#f8f9fa] uppercase whitespace-nowrap shrink-0 text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[#3b82f6] rounded"
        >
          VERITYCHECK
        </button>

        {/* Zone 2: Clean single-line Space Mono uppercase nav links */}
        <nav
          aria-label="Primary navigation"
          className="order-3 lg:order-2 w-full lg:w-auto flex items-center gap-6 sm:gap-8 overflow-x-auto pt-1 lg:pt-0"
        >
          <button
            type="button"
            onClick={() => onSelectView("analyzer")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "analyzer"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            Analyzer
          </button>
          <button
            type="button"
            onClick={() => onSelectView("qr")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "qr"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            QR Scanner
          </button>
          <button
            type="button"
            onClick={() => onSelectView("recovery")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "recovery"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            Scam Recovery Assistant
          </button>
          <button
            type="button"
            onClick={() => onSelectView("intelligence")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "intelligence"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            Scam Intelligence
          </button>
          <button
            type="button"
            onClick={() => onSelectView("tactics")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "tactics"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            Scam Tactics
          </button>
          <button
            type="button"
            onClick={() => onSelectView("history")}
            className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
              activeView === "history"
                ? "text-[#f8f9fa] border-[#3b82f6]"
                : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
            }`}
          >
            Recent Checks{historyCount > 0 ? ` (${historyCount})` : ""}
          </button>
        </nav>

        {/* Zone 3: Single primary action */}
        <div className="order-2 lg:order-3 shrink-0">
          <button
            type="button"
            onClick={onNewCheck}
            className="px-5 py-2.5 text-xs font-mono font-bold uppercase tracking-wider text-white bg-[#3b82f6] hover:bg-[#2563eb] rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6]"
          >
            New Check
          </button>
        </div>
      </div>
    </header>
  );
};
