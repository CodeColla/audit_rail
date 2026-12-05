import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { ShieldAlert } from "lucide-react";
import { useCan } from "../lib/auth";
import { PageHead } from "../lib/ui";

/** Shown instead of a page the signed-in user has no permission for. Reaching a URL by hand
 * (a bookmark, a pasted link) must say so, not sit on a loading skeleton for ever while the
 * API quietly answers 403. */
export function NotAllowed({ what, detail }: { what?: string; detail?: string }) {
  return (
    <div role="alert" data-testid="not-allowed">
      <PageHead eyebrow="Access" title="Not allowed"
        lead={detail ?? `Your role does not include access to ${what ?? "this page"}. Ask an administrator of your organisation if you need it.`} />
      <div className="card flex items-center gap-3 p-4 text-sm text-txt2">
        <ShieldAlert size={18} strokeWidth={1.8} className="shrink-0 text-txt3" />
        <span>
          Nothing here has been changed. <Link to="/" className="font-medium text-accent">Back to the dashboard</Link>
        </span>
      </div>
    </div>
  );
}

/** Render `children` only when the user holds `module.action`. This hides, it does not secure:
 * the API re-checks every request. */
export function RequireCan({ module, action = "view", what, children }: {
  module: string; action?: string; what?: string; children: ReactNode;
}) {
  const can = useCan();
  return can(module, action) ? <>{children}</> : <NotAllowed what={what} />;
}
