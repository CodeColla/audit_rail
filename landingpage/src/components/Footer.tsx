import { Wordmark, PoweredBy } from "./Brand";
import { SALES_EMAIL, mailto } from "../lib/env";

// No Privacy/Terms links — no such pages exist anywhere in webui/src/pages, so don't link to
// a 404.
export function Footer() {
  return (
    <footer className="border-t border-hair/70 px-4 py-10 sm:px-6">
      <div className="mx-auto flex max-w-6xl flex-col items-center gap-4 sm:flex-row sm:justify-between">
        <Wordmark size="sm" />
        <p className="text-sm text-txt2">
          Talk to us:{" "}
          <a href={mailto("Auditrail")} className="font-semibold text-ink underline-offset-2 hover:underline">
            {SALES_EMAIL}
          </a>
        </p>
        <PoweredBy />
      </div>
    </footer>
  );
}
