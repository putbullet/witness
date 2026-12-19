import UserPageShell from '../components/layout/UserPageShell.jsx';
import CaptureWorkspace from '../components/captures/CaptureWorkspace.jsx';

export default function CapturesPage() {
  return <UserPageShell title="My captures" titleId="captures-page-title" description="Import and manage your network captures." fallbackClassName="captures-page"><CaptureWorkspace /></UserPageShell>;
}
