import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { get } from "../../lib/api";
import { useCan } from "../../lib/auth";
import { Card } from "../../lib/ui";

/** #85: what this person can reach, from the access register. Hidden without access_register.view. */
export function PersonAccessCard({ personId }: { personId: string }) {
  const can = useCan();
  const allowed = can("access_register", "view");
  const q = useQuery({
    queryKey: ["access-register", "person", personId], enabled: allowed,
    queryFn: () => get<{ applications: number; live_grants: number }>(`/access-register/people/${personId}/grants`),
  });
  if (!allowed || !q.data) return null;
  return (
    <Card>
      <div className="flex items-center justify-between gap-3" data-testid="person-access-card">
        <div className="eyebrow">Access ({q.data.applications} application{q.data.applications === 1 ? "" : "s"})</div>
        <Link to={`/access-register/people/${personId}`} className="text-label font-medium text-accent hover:underline">
          View access</Link>
      </div>
      <div className="mt-1 text-label text-txt3">{q.data.live_grants} live account(s) in the access register.</div>
    </Card>
  );
}
