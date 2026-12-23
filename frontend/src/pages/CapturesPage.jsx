import { useState } from 'react';
import { useLocation } from 'react-router';
import UserPageShell from '../components/layout/UserPageShell.jsx';
import CaptureWorkspace from '../components/captures/CaptureWorkspace.jsx';

export default function CapturesPage() {
  const location = useLocation();
  const [importOpen, setImportOpen] = useState(Boolean(location.state?.importCapture));
  return <UserPageShell action={{ icon: 'upload', label: 'Import capture', onClick: () => setImportOpen(true) }} title="My captures" titleId="captures-page-title" description="Validate PCAP and PCAPNG files, inspect packets and start analyses." fallbackClassName="captures-page"><CaptureWorkspace importOpen={importOpen} setImportOpen={setImportOpen} /></UserPageShell>;
}
