import WorkspaceIcon from './WorkspaceIcon.jsx';

export default function AccountSummary({ account }) {
  const fullName = `${account.firstName} ${account.lastName}`.trim() || account.email;
  const role = account.role === 'ADMIN' ? 'Administrator' : 'User';
  const items = [
    { label: 'Role', value: role, detail: 'Workspace access', icon: 'shield', tone: 'teal' },
    { label: 'Email address', value: account.email, detail: 'Current account', icon: 'mail', tone: 'blue' },
    { label: 'Name', value: fullName, detail: 'Account holder', icon: 'person', tone: 'sand' },
  ];

  return (
    <dl className="dashboard-account-summary" aria-label="Your account">
      {items.map((item) => (
        <div className="dashboard-summary-card" key={item.label}>
          <span className={`dashboard-summary-card__icon dashboard-summary-card__icon--${item.tone}`}>
            <WorkspaceIcon name={item.icon} />
          </span>
          <div className="dashboard-summary-card__content">
            <dt className="dashboard-summary-card__label">{item.label}</dt>
            <dd>
              <span title={item.value}>{item.value}</span>
              <small>{item.detail}</small>
            </dd>
          </div>
        </div>
      ))}
    </dl>
  );
}
