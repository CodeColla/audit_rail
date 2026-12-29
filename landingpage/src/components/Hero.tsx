import { motion, useReducedMotion } from "framer-motion";
import { ShieldCheck, Server, WifiOff, KeyRound } from "lucide-react";
import { mailto } from "../lib/env";

const HIGHLIGHTS = [
  { icon: ShieldCheck, label: "Audits, controls, evidence, risk, privacy" },
  { icon: Server, label: "Server monitoring and vulnerability scanning" },
  { icon: WifiOff, label: "On your own servers, works air-gapped" },
  { icon: KeyRound, label: "Licensed per deployment" },
];

export function Hero() {
  const reduceMotion = useReducedMotion();

  const rise = (delay: number) =>
    reduceMotion
      ? {}
      : {
          initial: { opacity: 0, y: 16 },
          animate: { opacity: 1, y: 0 },
          transition: { duration: 0.5, delay, ease: "easeOut" as const },
        };

  return (
    <section id="top" className="hero-surface relative overflow-hidden px-4 py-24 sm:px-6 sm:py-32">
      <div aria-hidden className="hero-rails pointer-events-none absolute inset-0" />
      <div className="relative mx-auto max-w-3xl text-center">
        <motion.p
          {...rise(0)}
          className="mx-auto inline-block rounded-full border border-hair bg-paper px-3 py-1 text-label font-semibold uppercase tracking-wide text-accent"
        >
          GRC + Security Operations
        </motion.p>
        <motion.h1
          {...rise(0.08)}
          className="mt-6 text-4xl font-semibold leading-tight tracking-tight text-ink sm:text-hero"
        >
          GRC + Security Operations<br className="hidden sm:block" /> in one place.
        </motion.h1>
        <motion.p {...rise(0.16)} className="mx-auto mt-6 max-w-2xl text-body text-txt2 sm:text-subtitle">
          Audits, controls, evidence, risk and privacy alongside server monitoring and
          vulnerability scanning — on your own servers, in one console for your compliance and
          security teams.
        </motion.p>
        <motion.div {...rise(0.24)} className="mt-10 flex flex-col items-center justify-center gap-3 sm:flex-row">
          <a
            href={mailto("Auditrail demo request")}
            className="w-full rounded-xl bg-accent px-6 py-3 text-center text-sm font-semibold text-paper shadow-card transition-colors hover:bg-accent-hover sm:w-auto"
          >
            Request a demo
          </a>
          <a
            href="#features"
            className="w-full rounded-xl border border-hair bg-paper px-6 py-3 text-center text-sm font-semibold text-ink transition-colors hover:border-ink/30 sm:w-auto"
          >
            See what's inside
          </a>
        </motion.div>
        <motion.ul
          {...rise(0.32)}
          className="mx-auto mt-12 grid max-w-2xl grid-cols-1 gap-x-8 gap-y-3 text-left sm:grid-cols-2"
        >
          {HIGHLIGHTS.map(({ icon: Icon, label }) => (
            <li key={label} className="flex items-center gap-2.5 text-sm text-txt2">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent/10 text-accent">
                <Icon size={15} strokeWidth={2} aria-hidden />
              </span>
              {label}
            </li>
          ))}
        </motion.ul>
      </div>
    </section>
  );
}
