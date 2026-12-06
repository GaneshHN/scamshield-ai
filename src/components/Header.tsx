import React from "react";

export type AppView =
  | "analyzer"
  | "demo"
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
 * Top navigation header switching between all VerityCheck 2.0 workspaces,
 * plus a one-click New Check reset action.
 */
export const Header: React.FC<HeaderProps> = ({
  activeView,
  onSelectView,
  onNewCheck,
  historyCount,
}) => {
  const navItems: Array<{ id: AppView; label: string }> = [
    { id: "analyzer", label: "Analyzer" },
    { id: "demo", label: "Demo Mode" },
    { id: "qr", label: "QR Scanner" },
    { id: "recovery", label: "Scam Recovery Assistant" },
    { id: "intelligence", label: "Scam Intelligence" },
    { id: "tactics", label: "Scam Tactics" },
    {
      id: "history",
      label: `Recent Checks${historyCount > 0 ? ` (${historyCount})` : ""}`,
    },
  ];

  return (
    <header className="shrink-0 bg-[#0f1012] border-b border-white/10 px-4 sm:px-6 lg:px-8 py-4 lg:py-5">
      <div className="flex flex-wrap lg:grid lg:grid-cols-[auto_1fr_auto] items-center justify-between gap-4 lg:gap-6">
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
          className="order-3 lg:order-2 w-full lg:w-auto flex items-center gap-4 sm:gap-6 overflow-x-auto pt-1 lg:pt-0"
        >
          {navItems.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? "page" : undefined}
                onClick={() => onSelectView(item.id)}
                className={`font-mono text-xs uppercase tracking-wider pb-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#3b82f6] ${
                  isActive
                    ? "text-[#f8f9fa] border-[#3b82f6]"
                    : "text-[#f8f9fa]/60 border-transparent hover:text-[#f8f9fa]"
                }`}
              >
                {item.label}
              </button>
            );
          })}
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
