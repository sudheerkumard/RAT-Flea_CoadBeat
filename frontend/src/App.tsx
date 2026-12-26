import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './auth';
import { Layout } from './layout';
import { Spinner } from './ui';
import { AICopilot, Assets, Executive, FindingDetail, Findings, Login, Operations, Validation } from './pages/core';
import { AISecurity, AppSec, AttackPaths, Cloud, Graph, Investigation, Risk, SupplyChain, ThreatModeling } from './pages/intel';
import { Admin, Agents, Audit, Compliance, Exceptions, Integrations, Policy, PullRequests, Remediation, Reports } from './pages/govern';

function Protected({ children }: { children: JSX.Element }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="h-full grid place-items-center"><Spinner label="Opening session…" /></div>;
  if (!user) return <Navigate to="/login" replace />;
  return <Layout>{children}</Layout>;
}

function PublicOnly({ children }: { children: JSX.Element }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="h-full grid place-items-center"><Spinner label="Loading…" /></div>;
  if (user) return <Navigate to="/" replace />;
  return children;
}

function NotFound() {
  return (
    <div className="card p-8 text-center">
      <div className="text-2xl font-bold">Page not found</div>
      <p className="text-sm muted mt-2">This route does not exist in the console.</p>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<PublicOnly><Login /></PublicOnly>} />
          <Route path="/" element={<Protected><Executive /></Protected>} />
          <Route path="/operations" element={<Protected><Operations /></Protected>} />
          <Route path="/assets" element={<Protected><Assets /></Protected>} />
          <Route path="/findings" element={<Protected><Findings /></Protected>} />
          <Route path="/findings/:id" element={<Protected><FindingDetail /></Protected>} />
          <Route path="/risk" element={<Protected><Risk /></Protected>} />
          <Route path="/graph" element={<Protected><Graph /></Protected>} />
          <Route path="/attack-paths" element={<Protected><AttackPaths /></Protected>} />
          <Route path="/validation" element={<Protected><Validation /></Protected>} />
          <Route path="/remediation" element={<Protected><Remediation /></Protected>} />
          <Route path="/pull-requests" element={<Protected><PullRequests /></Protected>} />
          <Route path="/cloud" element={<Protected><Cloud /></Protected>} />
          <Route path="/appsec" element={<Protected><AppSec /></Protected>} />
          <Route path="/supply-chain" element={<Protected><SupplyChain /></Protected>} />
          <Route path="/threat-modeling" element={<Protected><ThreatModeling /></Protected>} />
          <Route path="/ai-security" element={<Protected><AISecurity /></Protected>} />
          <Route path="/investigation" element={<Protected><Investigation /></Protected>} />
          <Route path="/compliance" element={<Protected><Compliance /></Protected>} />
          <Route path="/exceptions" element={<Protected><Exceptions /></Protected>} />
          <Route path="/policy" element={<Protected><Policy /></Protected>} />
          <Route path="/agents" element={<Protected><Agents /></Protected>} />
          <Route path="/integrations" element={<Protected><Integrations /></Protected>} />
          <Route path="/reports" element={<Protected><Reports /></Protected>} />
          <Route path="/audit" element={<Protected><Audit /></Protected>} />
          <Route path="/admin" element={<Protected><Admin /></Protected>} />
          <Route path="/ai" element={<Protected><AICopilot /></Protected>} />
          <Route path="*" element={<Protected><NotFound /></Protected>} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
