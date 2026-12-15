import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import AccountSummary from '../components/layout/AccountSummary.jsx';
import CaptureWorkspace from '../components/captures/CaptureWorkspace.jsx';

const navigation = [
  { label: 'Overview', href: '#overview', icon: 'overview' },
  { label: 'Import capture', href: '#capture-import', icon: 'upload' },
  { label: 'My captures', href: '#capture-library', icon: 'files' },
  { label: 'Analysis history', href: '/espace/analyses', icon: 'history' },
];

export default function UserDashboard(props) {
  return (
    <DashboardLayout
      {...props}
      workspace="My workspace"
      navigation={navigation}
      title="User dashboard"
      description="Your network captures, all in one place."
      action={{ href: '#capture-import', label: 'Import capture', icon: 'upload' }}
    >
      <AccountSummary account={props.account} />
      <CaptureWorkspace />
    </DashboardLayout>
  );
}
