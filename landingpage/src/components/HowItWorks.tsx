import { motion, useReducedMotion } from "framer-motion";

const STEPS = [
  {
    title: "Deploy on your servers",
    body: "A Docker Compose appliance on your own hardware or a dedicated instance. It works offline and air-gapped, with no cloud service needed to run it.",
  },
  {
    title: "Collect the proof",
    body: "Agents, the bundled scanner and read-only integrations gather host posture, findings and evidence snapshots on a schedule.",
  },
  {
    title: "Test controls automatically",
    body: "Control tests check controls against what was collected. A failure opens a finding with an owner, a due date and a corrective action.",
  },
  {
    title: "Answer once, reuse",
    body: "Map a customer's questionnaire to your controls and answer from the library. The next audit asking the same thing is a review, not a rewrite.",
  },
];

export function HowItWorks() {
  const reduceMotion = useReducedMotion();

  return (
    <section id="how-it-works" className="scroll-mt-16 px-4 py-24 sm:px-6">
      <div className="mx-auto max-w-5xl">
        <div className="mx-auto max-w-2xl text-center">
          <h2 className="text-2xl font-semibold text-ink sm:text-display">How it works</h2>
          <p className="mt-4 text-body text-txt2">
            Built for teams who serve regulated customers: one customer sends a 200-question
            security questionnaire, their auditor follows up, and next quarter another customer
            asks the same things in different words. Auditrail keeps the answers and the proof
            behind them current.
          </p>
        </div>
        <div className="relative mt-16">
          <div aria-hidden className="absolute left-0 right-0 top-5 hidden h-px bg-hair sm:block" />
          <motion.div
            aria-hidden
            className="absolute left-0 top-5 hidden h-px bg-accent sm:block"
            initial={reduceMotion ? { width: "100%" } : { width: "0%" }}
            whileInView={{ width: "100%" }}
            viewport={{ once: true }}
            transition={{ duration: reduceMotion ? 0 : 1.1, ease: "easeInOut" }}
          />
          <div className="grid grid-cols-1 gap-10 sm:grid-cols-4 sm:gap-6">
            {STEPS.map((s, i) => (
              <motion.div
                key={s.title}
                initial={reduceMotion ? undefined : { opacity: 0, y: 16 }}
                whileInView={reduceMotion ? undefined : { opacity: 1, y: 0 }}
                viewport={{ once: true }}
                transition={{ duration: 0.4, delay: reduceMotion ? 0 : i * 0.12, ease: "easeOut" }}
              >
                <div className="relative z-10 flex h-10 w-10 items-center justify-center rounded-full border border-hair bg-paper text-sm font-semibold text-ink shadow-card">
                  {i + 1}
                </div>
                <h3 className="mt-4 text-subtitle font-semibold text-ink">{s.title}</h3>
                <p className="mt-2 text-sm text-txt2">{s.body}</p>
              </motion.div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
