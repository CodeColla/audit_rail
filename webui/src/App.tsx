import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./lib/auth";
import { Shell } from "./components/Shell";
import { AuditorApp } from "./components/AuditorApp";
import Login from "./pages/auth/Login";
import Signup from "./pages/auth/Signup";
import ChangePassword from "./pages/auth/ChangePassword";
import AuditorEntry from "./pages/audits/AuditorEntry";
import Sign from "./pages/auth/Sign";
import Dashboard from "./pages/admin/Dashboard";
import Controls from "./pages/controls/Controls";
import Frameworks from "./pages/controls/Frameworks";
import Soa from "./pages/controls/Soa";
import ScopeProfile from "./pages/scope/ScopeProfile";            // 1.6.0 #86
import ProposalReview from "./pages/scope/ProposalReview";        // 1.6.0 #86
import ScopeOnboarding from "./pages/scope/ScopeOnboarding";      // 1.6.0 #86
import Mappings from "./pages/documents/Mappings";
import ControlDetail from "./pages/controls/ControlDetail";
import Registers from "./pages/registers/Registers";
import Risks from "./pages/registers/Risks";
import Assets from "./pages/registers/Assets";
import DataInventory from "./pages/registers/DataInventory";
import ThirdParties from "./pages/registers/ThirdParties";
import Incidents from "./pages/registers/Incidents";
import Certificates from "./pages/registers/Certificates";
import Vulnerabilities from "./pages/security/Vulnerabilities";
import ScanDetail from "./pages/security/ScanDetail";
import Findings from "./pages/audits/Findings";
import ControlTests from "./pages/controls/ControlTests";
import ControlTestDetail from "./pages/controls/ControlTestDetail";
import Roles from "./pages/people/Roles";
import People from "./pages/people/People";
import Training from "./pages/people/Training";
import Documents from "./pages/documents/Documents";
import DocumentDetail from "./pages/documents/DocumentDetail";
import Audits from "./pages/audits/Audits";
import AnswerLibrary from "./pages/audits/AnswerLibrary";
import AccessReviews from "./pages/accessreviews/AccessReviews";
import AccessReviewCampaign from "./pages/accessreviews/Campaign";
import AccessRegister, { PersonAccess } from "./pages/accessreviews/AccessRegister"; // [1.6.0 #85]
import Import from "./pages/documents/Import";
import Workspace from "./pages/audits/Workspace";
import Evidence from "./pages/admin/Evidence";
import EvidenceDetail from "./pages/admin/EvidenceDetail";
import Tasks from "./pages/admin/Tasks";
import Reports from "./pages/admin/Reports";
import Admin from "./pages/admin/Admin";
import ApiTokens from "./pages/admin/ApiTokens";
import TrustSettings from "./pages/admin/TrustSettings";
import { SettingsRedirect } from "./pages/admin/SettingsTabs";
import Integrations from "./pages/admin/integrations/Integrations";
import IntegrationDetail from "./pages/admin/integrations/IntegrationDetail";
import Servers from "./pages/Servers";
import TrustPage from "./pages/trust/TrustPage";
import TrustAccess from "./pages/trust/TrustAccess";
import { RequireCan } from "./components/RequireCan";
import VendorQuestionnaire from "./pages/vendor/VendorQuestionnaire";
import QuestionnaireReview from "./pages/registers/vendor/QuestionnaireReview";
import TemplateEditor from "./pages/registers/vendor/TemplateEditor";

export default function App() {
  const { user } = useAuth();
  // [1.5.0 #35 public branch] The vendor questionnaire link: public and standalone in every auth
  // state, like /sign/ — a vendor has no account here.
  if (window.location.pathname.startsWith("/vendor/"))
    return (
      <Routes>
        <Route path="/vendor/:ref" element={<VendorQuestionnaire />} />
      </Routes>
    );
  // The magic-link signing page is public and standalone — reachable in every auth state,
  // so it's matched before the guest/member/login branches (a logged-out signer must not
  // bounce to /login). It's always a fresh full-page load from the emailed link.
  if (window.location.pathname.startsWith("/sign/"))
    return (
      <Routes>
        <Route path="/sign/:token" element={<Sign />} />
      </Routes>
    );
  // #33: the public trust page and a granted visitor's access link. Public and standalone in
  // every auth state, like /sign/ — a signed-in member previewing their own page must see what
  // a visitor sees, not be routed into the app.
  if (window.location.pathname.startsWith("/trust/"))
    return (
      <Routes>
        <Route path="/trust/:slug" element={<TrustPage />} />
        <Route path="/trust/:slug/access/:token" element={<TrustAccess />} />
        <Route path="*" element={<TrustPage />} />
      </Routes>
    );
  // The auditor invite link must work in ANY auth state. It used to be routed only in the
  // logged-out branch, so a member who generated the link and clicked it landed on the
  // wildcard and was silently redirected home — making the link look broken to the very
  // person sharing it. AuditorEntry swaps the session for the guest one.
  if (window.location.pathname.startsWith("/auditor"))
    return (
      <Routes>
        <Route path="/auditor" element={<AuditorEntry />} />
      </Routes>
    );
  if (user?.kind === "guest") return <AuditorApp />;
  if (!user) {
    return (
      <Routes>
        <Route path="/auditor" element={<AuditorEntry />} />
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }
  // The 30-day policy has elapsed: nothing else is reachable until it's changed. The API
  // enforces this independently — this only saves the user from 400s on every screen.
  if (user.must_change_password) {
    return (
      <Routes>
        <Route path="*" element={<ChangePassword />} />
      </Routes>
    );
  }
  return (
    <Shell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/audits" element={<Audits />} />
        <Route path="/answer-library" element={<RequireCan module="answer_library" what="the answer library"><AnswerLibrary /></RequireCan>} />
        <Route path="/audits/import" element={<Import />} />
        <Route path="/mappings" element={<Mappings />} />
        <Route path="/mappings/:id" element={<Mappings />} />
        <Route path="/audits/:id" element={<Workspace />} />
        <Route path="/people" element={<People />} />
        <Route path="/training" element={<Training />} />
        <Route path="/access-reviews" element={<RequireCan module="access_reviews" what="access reviews"><AccessReviews /></RequireCan>} />
        <Route path="/access-reviews/:id" element={<RequireCan module="access_reviews" what="access reviews"><AccessReviewCampaign /></RequireCan>} />
        {/* [1.6.0 #85 routes] */}
        <Route path="/access-register" element={<RequireCan module="access_register" what="the access register"><AccessRegister /></RequireCan>} />
        <Route path="/access-register/apps/:appId" element={<RequireCan module="access_register" what="the access register"><AccessRegister /></RequireCan>} />
        <Route path="/access-register/people/:personId" element={<RequireCan module="access_register" what="the access register"><PersonAccess /></RequireCan>} />
        <Route path="/controls" element={<Controls />} />
        <Route path="/frameworks" element={<Frameworks />} />
        <Route path="/frameworks/:id" element={<Frameworks />} />
        <Route path="/frameworks/:id/soa" element={<RequireCan module="soa" what="the Statement of Applicability"><Soa /></RequireCan>} />
        {/* [1.6.0 #86 routes] */}
        <Route path="/scope" element={<RequireCan module="soa" what="the scope profile"><ScopeProfile /></RequireCan>} />
        <Route path="/scope/proposals/:id" element={<RequireCan module="soa" what="the scope profile"><ProposalReview /></RequireCan>} />
        <Route path="/onboarding/scope" element={<RequireCan module="soa" what="the scope profile"><ScopeOnboarding /></RequireCan>} />
        {/* P4-S3: the five registers are top-level modules with deep-linkable rows.
            /registers redirects to /risks so old links still work. */}
        <Route path="/registers" element={<Registers />} />
        <Route path="/risks" element={<Risks />} />
        <Route path="/risks/view/:id" element={<Risks />} />
        <Route path="/assets" element={<Assets />} />
        <Route path="/assets/view/:id" element={<Assets />} />
        <Route path="/data" element={<DataInventory />} />
        {/* [1.5.0 #34 routes] */}
        <Route path="/data/processing" element={<DataInventory />} />
        <Route path="/data/processing/view/:id" element={<DataInventory />} />
        <Route path="/data/dpias" element={<DataInventory />} />
        <Route path="/data/dpias/:id" element={<DataInventory />} />
        <Route path="/data/requests" element={<DataInventory />} />
        <Route path="/data/requests/view/:id" element={<DataInventory />} />
        <Route path="/certificates" element={<RequireCan module="certificates" what="certificates & licences"><Certificates /></RequireCan>} />
        <Route path="/certificates/view/:id" element={<RequireCan module="certificates" what="certificates & licences"><Certificates /></RequireCan>} />
        <Route path="/third-parties" element={<ThirdParties />} />
        <Route path="/third-parties/view/:id" element={<ThirdParties />} />
        {/* [1.5.0 #35 routes] */}
        <Route path="/third-parties/assessments" element={<RequireCan module="third_parties" what="vendor assessments"><ThirdParties /></RequireCan>} />
        <Route path="/third-parties/templates" element={<RequireCan module="third_parties" what="vendor questionnaire templates"><ThirdParties /></RequireCan>} />
        <Route path="/third-parties/templates/:id" element={<RequireCan module="third_parties" what="vendor questionnaire templates"><TemplateEditor /></RequireCan>} />
        <Route path="/third-parties/questionnaires/:id" element={<RequireCan module="third_parties" what="vendor questionnaires"><QuestionnaireReview /></RequireCan>} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/incidents/view/:id" element={<Incidents />} />
        {/* P4-S5: a control gets a full page, not a Drawer — it's the record the whole
            "answer once, reuse everywhere" premise rests on, too much to cram into 560px. */}
        <Route path="/controls/view/:id" element={<ControlDetail />} />
        {/* P4-S8: a real page, not the list with a drawer on top. The old form resolved
            the drawer out of the LIST response, so a deep link only worked when the row
            happened to be in the fetch — otherwise you got the vault and no explanation. */}
        <Route path="/evidence/view/:id" element={<EvidenceDetail />} />
        <Route path="/people/view/:id" element={<People />} />
        <Route path="/documents" element={<Documents />} />
        <Route path="/documents/:id" element={<DocumentDetail />} />
        <Route path="/policies" element={<Navigate to="/documents?type=POLICY" replace />} />
        <Route path="/evidence" element={<Evidence />} />
        <Route path="/tasks" element={<Tasks />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/roles" element={<RequireCan module="roles" what="Roles & permissions"><Roles /></RequireCan>} />
        <Route path="/admin" element={<RequireCan module="users" what="Administration"><Admin /></RequireCan>} />
        <Route path="/admin/api-tokens" element={<RequireCan module="org" what="API tokens"><ApiTokens /></RequireCan>} />
        <Route path="/admin/trust" element={<RequireCan module="trust_center" what="the trust page"><TrustSettings /></RequireCan>} />
        {/* [1.4.0 #69 routes] Security → Vulnerabilities, and the org-wide findings register. */}
        <Route path="/vulnerabilities" element={<RequireCan module="vulnerabilities" what="vulnerabilities"><Vulnerabilities /></RequireCan>} />
        <Route path="/vulnerabilities/view/:id" element={<RequireCan module="vulnerabilities" what="vulnerabilities"><Vulnerabilities /></RequireCan>} />
        <Route path="/vulnerabilities/scans/:id" element={<RequireCan module="vulnerabilities" what="vulnerabilities"><ScanDetail /></RequireCan>} />
        <Route path="/findings" element={<RequireCan module="audits" what="findings"><Findings /></RequireCan>} />
        <Route path="/control-tests" element={<RequireCan module="control_tests" what="control tests"><ControlTests /></RequireCan>} />
        <Route path="/control-tests/:id" element={<RequireCan module="control_tests" what="control tests"><ControlTestDetail /></RequireCan>} />
        <Route path="/findings/view/:id" element={<RequireCan module="audits" what="findings"><Findings /></RequireCan>} />
        {/* [1.4.0 #36 routes] */}
        <Route path="/admin/integrations" element={<RequireCan module="connectors" what="Integrations"><Integrations /></RequireCan>} />
        <Route path="/admin/integrations/:id" element={<RequireCan module="connectors" what="Integrations"><IntegrationDetail /></RequireCan>} />
        {/* [1.4.0 #56 routes] Security → Servers; a server opens in a drawer over the list. */}
        <Route path="/servers" element={<RequireCan module="servers" what="Servers"><Servers /></RequireCan>} />
        <Route path="/servers/view/:id" element={<RequireCan module="servers" what="Servers"><Servers /></RequireCan>} />
        {/* [1.5.0 #80 routes] */}
        <Route path="/settings" element={<SettingsRedirect />} />
        <Route path="/account/password" element={<ChangePassword />} />
        <Route path="/login" element={<Navigate to="/" replace />} />
        <Route path="/signup" element={<Navigate to="/" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  );
}
