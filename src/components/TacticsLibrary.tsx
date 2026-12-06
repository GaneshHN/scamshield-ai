import React from "react";
import { ArrowRight } from "lucide-react";
import { SCAM_TACTICS, SAMPLE_SCENARIOS } from "../data/scamReference";
import { SampleScenario } from "../types";

interface TacticsLibraryProps {
  onTestScenario: (scenario: SampleScenario) => void;
}

/**
 * Educational reference view detailing common social-engineering patterns,
 * telltale signs, safer habits, and links to load matching examples in the Analyzer.
 */
export const TacticsLibrary: React.FC<TacticsLibraryProps> = ({
  onTestScenario,
}) => {
  return (
    <section className="space-y-8">
      <div className="max-w-2xl">
        <span className="font-mono text-[11px] uppercase tracking-[0.15em] text-[#3b82f6] font-bold block mb-2">
          Pattern Reference
        </span>
        <h1 className="font-display text-3xl sm:text-5xl font-extrabold leading-[0.95] tracking-[-0.05em] text-[#f8f9fa]">
          Common digital scam patterns
        </h1>
        <p className="mt-4 text-sm sm:text-base text-[#f8f9fa]/65 leading-relaxed">
          Understanding how social-engineering attacks manipulate attention helps you spot
          warning signs faster—even before running a check.
        </p>
      </div>

      {/* Two-column educational pattern cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {SCAM_TACTICS.map((tactic, index) => {
          // Resolve the matching quick-test scenario; fall back to the first example if missing.
          const linkedScenario =
            SAMPLE_SCENARIOS.find((s) => s.id === tactic.linkedScenarioId) ??
            SAMPLE_SCENARIOS[0];
          const num = String(index + 1).padStart(2, "0");

          return (
            <article
              key={tactic.id}
              className="bg-[#0f1012]/90 border border-white/10 rounded-[6px] p-6 flex flex-col justify-between gap-5"
            >
              <div>
                <p className="font-mono text-[11px] uppercase tracking-wider text-[#f8f9fa]/55">
                  <span className="text-[#3b82f6] font-bold">{num}.</span>{" "}
                  {tactic.frequency}
                </p>
                <h2 className="mt-2 font-display text-xl font-bold tracking-tight text-[#f8f9fa]">
                  {tactic.title}
                </h2>
                <p className="mt-2 text-sm text-[#f8f9fa]/65 leading-relaxed">
                  {tactic.mechanism}
                </p>

                <div className="mt-4 pt-4 border-t border-white/10">
                  <h3 className="font-mono text-[11px] uppercase tracking-wider font-bold text-[#f8f9fa]/80 mb-2">
                    Telltale Warning Signs
                  </h3>
                  <ul className="space-y-1.5 text-sm text-[#f8f9fa]/65">
                    {tactic.telltaleSigns.map((sign, idx) => (
                      <li key={idx}>• {sign}</li>
                    ))}
                  </ul>
                </div>

                <div className="mt-4 pt-4 border-t border-white/10">
                  <h3 className="font-mono text-[11px] uppercase tracking-wider font-bold text-[#f8f9fa]/80 mb-1">
                    Safer Habit
                  </h3>
                  <p className="text-sm text-[#f8f9fa]/85 leading-relaxed">
                    {tactic.defenseHabit}
                  </p>
                </div>
              </div>

              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => onTestScenario(linkedScenario)}
                  className="inline-flex items-center gap-1.5 font-mono text-xs uppercase font-bold text-[#3b82f6] hover:text-blue-400 transition-colors cursor-pointer"
                >
                  <span>Load realistic example in Analyzer</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </article>
          );
        })}
      </div>
    </section>
  );
};
