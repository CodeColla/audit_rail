import { SALES_EMAIL, mailto } from "../lib/env";

// Visual recipe ported from webui/src/components/AuthLayout.tsx's Panel(): ink background,
// masked rail texture, one accent bloom.
export function CTASection() {
  return (
    <section id="contact" className="relative overflow-hidden bg-ink px-4 py-24 sm:px-6">
      <div aria-hidden className="hero-rails-dark pointer-events-none absolute inset-0" />
      <div
        aria-hidden
        className="pointer-events-none absolute -left-32 -top-32 h-96 w-96 rounded-full bg-accent opacity-[0.13] blur-3xl"
      />
      <div className="relative mx-auto max-w-2xl text-center">
        <h2 className="text-2xl font-semibold text-paper sm:text-display">
          See it on your own audits
        </h2>
        <p className="mt-4 text-body text-[#8794A6]">
          Tell us which frameworks you are audited against and what you run. We will walk you
          through Auditrail on a real audit and scope a licence for your deployment.
        </p>
        <div className="mt-8 flex flex-col items-center justify-center gap-3 sm:flex-row">
          <a
            href={mailto("Auditrail demo request")}
            className="w-full rounded-xl bg-accent px-6 py-3 text-center text-sm font-semibold text-paper shadow-card transition-colors hover:bg-accent-hover sm:w-auto"
          >
            Talk to us
          </a>
          <a
            href={mailto("Auditrail")}
            className="w-full break-all rounded-xl border border-white/15 px-6 py-3 text-center text-sm font-semibold text-paper transition-colors hover:border-white/40 sm:w-auto"
          >
            {SALES_EMAIL}
          </a>
        </div>
      </div>
    </section>
  );
}
