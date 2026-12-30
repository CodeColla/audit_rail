import { motion, useReducedMotion } from "framer-motion";
import { Container, WifiOff, Layers, Lock, BellRing, KeyRound, Check } from "lucide-react";
import { SALES_EMAIL, mailto } from "../lib/env";

const DEPLOYMENT = [
  {
    icon: Container,
    title: "Turnkey on-prem appliance",
    body: "Docker Compose on your own servers, or a dedicated instance run for you.",
  },
  {
    icon: WifiOff,
    title: "Works offline / air-gapped",
    body: "No CDN, no cloud service, no outside call needed; agent installers are built offline.",
  },
  {
    icon: Layers,
    title: "No third-party consoles",
    body: "The scanner and Fleet run headless. Auditrail is the only screen your team uses.",
  },
  {
    icon: Lock,
    title: "Multi-tenant, row-level security",
    body: "Every row is scoped to its organisation, enforced in PostgreSQL itself.",
  },
  {
    icon: BellRing,
    title: "Alerts you own",
    body: "In-app notifications and signed webhooks into the tools you already run.",
  },
];

const LICENCE_POINTS = [
  "Licensed per deployment, with one licence key for each deployment",
  "Installed on your servers (on-prem, offline / air-gapped) or a dedicated instance",
  "Set up with your team, scoped to the frameworks and systems you run",
];

export function DeploymentLicensing() {
  const reduceMotion = useReducedMotion();
  const rise = (delay: number) => ({
    initial: reduceMotion ? undefined : { opacity: 0, y: 16 },
    whileInView: reduceMotion ? undefined : { opacity: 1, y: 0 },
    viewport: { once: true },
    transition: { duration: 0.45, delay: reduceMotion ? 0 : delay, ease: "easeOut" as const },
  });

  return (
    <section id="deployment" className="scroll-mt-16 border-t border-hair/70 bg-canvas px-4 py-24 sm:px-6">
      <div className="mx-auto max-w-6xl">
        <div className="mx-auto max-w-2xl text-center">
          <p className="text-label font-semibold uppercase tracking-wide text-accent">Deployment & licensing</p>
          <h2 className="mt-3 text-2xl font-semibold text-ink sm:text-display">
            Runs on your servers, licensed per deployment
          </h2>
          <p className="mt-4 text-body text-txt2">
            Auditrail is deployed for each customer, not shared. Your data, scans and agents stay
            on infrastructure you control.
          </p>
        </div>

        <div className="mt-14 grid grid-cols-1 gap-6 lg:grid-cols-5">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-3">
            {DEPLOYMENT.map(({ icon: Icon, title, body }, i) => (
              <motion.div
                key={title}
                {...rise(i * 0.05)}
                className={
                  "flex gap-4 rounded-xl border border-hair bg-paper p-5 shadow-card" +
                  (i === DEPLOYMENT.length - 1 ? " sm:col-span-2" : "")
                }
              >
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-accent/10 text-accent">
                  <Icon size={20} strokeWidth={2} aria-hidden />
                </div>
                <div>
                  <h3 className="text-subtitle font-semibold text-ink">{title}</h3>
                  <p className="mt-1 text-sm text-txt2">{body}</p>
                </div>
              </motion.div>
            ))}
          </div>

          <motion.div
            {...rise(0.1)}
            className="flex flex-col rounded-xl border border-accent bg-paper p-7 shadow-card lg:col-span-2"
          >
            <div className="flex h-11 w-11 items-center justify-center rounded-full bg-accent/10 text-accent">
              <KeyRound size={22} strokeWidth={2} aria-hidden />
            </div>
            <p className="mt-4 text-title font-semibold text-ink">Licensing</p>
            <ul className="mt-4 flex flex-1 flex-col gap-3">
              {LICENCE_POINTS.map((p) => (
                <li key={p} className="flex gap-2.5 text-sm text-txt2">
                  <Check size={16} strokeWidth={2.5} className="mt-0.5 shrink-0 text-ok" aria-hidden />
                  <span>{p}</span>
                </li>
              ))}
            </ul>
            <a
              href={mailto("Auditrail licence enquiry")}
              className="mt-7 rounded-xl bg-accent px-5 py-2.5 text-center text-sm font-semibold text-paper transition-colors hover:bg-accent-hover"
            >
              Contact us for a licence
            </a>
            <p className="mt-5 border-t border-dashed border-hair pt-4 text-xs text-txt3">
              Already a customer? Sign in at your own deployment's address. Can't find it? Write
              to{" "}
              <a href={mailto("Auditrail: finding our deployment")} className="font-semibold text-ink underline-offset-2 hover:underline">
                {SALES_EMAIL}
              </a>
              .
            </p>
          </motion.div>
        </div>
      </div>
    </section>
  );
}
