import CreateUserForm from '../components/CreateUserForm.jsx';
import DashboardLayout from '../components/layout/DashboardLayout.jsx';
import AccountSummary from '../components/layout/AccountSummary.jsx';
import WorkspaceIcon from '../components/layout/WorkspaceIcon.jsx';

const navigation = [
  { label: 'Overview', href: '#overview', icon: 'overview' },
  { label: 'User accounts', href: '#user-accounts', icon: 'users' },
];

export default function AdminDashboard(props) {
  return (
    <DashboardLayout
      {...props}
      workspace="Administration"
      navigation={navigation}
      title="Admin dashboard"
      description="Manage access to your Witness workspace."
      action={{ href: '#user-accounts', label: 'Create user', icon: 'plus' }}
    >
      <AccountSummary account={props.account} />
      <section className="dashboard-management-panel" id="user-accounts">
        <div className="dashboard-management-panel__heading">
          <div>
            <p className="dashboard-eyebrow">USER MANAGEMENT</p>
            <h2>Account access</h2>
            <p>Create an active Witness account with the standard User role.</p>
          </div>
          <span className="dashboard-management-panel__tag">
            <WorkspaceIcon name="users" />
            USER ACCOUNTS
          </span>
        </div>
        <CreateUserForm />
      </section>
    </DashboardLayout>
  );
}
