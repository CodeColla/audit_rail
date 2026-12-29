import { Wordmark } from "./Brand";
import { mailto } from "../lib/env";

const LINKS = [
  { href: "#features", label: "GRC" },
  { href: "#security-operations", label: "Security operations" },
  { href: "#frameworks", label: "Frameworks" },
  { href: "#how-it-works", label: "How it works" },
  { href: "#deployment", label: "Deployment" },
];

export function Nav() {
  return (
    <header className="sticky top-0 z-40 border-b border-hair/70 bg-paper/80 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
        <a href="#top" className="flex shrink-0 items-center">
          <Wordmark size="md" />
        </a>
        <nav className="hidden items-center gap-7 lg:flex">
          {LINKS.map((l) => (
            <a key={l.href} href={l.href} className="text-sm text-txt2 transition-colors hover:text-ink">
              {l.label}
            </a>
          ))}
        </nav>
        <a
          href={mailto("Auditrail demo request")}
          className="shrink-0 rounded-xl bg-ink px-4 py-2 text-sm font-semibold text-paper transition-colors hover:bg-ink/90"
        >
          Request a demo
        </a>
      </div>
    </header>
  );
}
