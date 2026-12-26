import { useLocation } from "react-router-dom";
import { PageHead } from "../../lib/ui";
import { ThirdPartiesTab } from "./Registers";
import { VendorTabs, vendorTabFor } from "./vendor/VendorTabs";
import AssessmentsQueue from "./vendor/AssessmentsQueue";
import Templates from "./vendor/Templates";

/**
 * P4-S3: Third parties is its own module now (it used to be a tab under Registers). The table and
 * drawer still live in Registers.tsx — this file is the page shell and the route target.
 * #35 adds the Assessments and Templates tabs; the questionnaire review and template editor
 * are their own pages (routes in App.tsx).
 */
export default function ThirdParties() {
  const tab = vendorTabFor(useLocation().pathname);
  return (
    <>
      <PageHead eyebrow="Program" title="Third parties"
        lead="Who you depend on, their own sub-processors (the bank's fourth parties), the agreements in force, and when each was last assessed." />
      <VendorTabs />
      {tab === "vendors" && <ThirdPartiesTab />}
      {tab === "assessments" && <AssessmentsQueue />}
      {tab === "templates" && <Templates />}
    </>
  );
}
