const iconShapes = {
  search: <><circle cx="10.5" cy="10.5" r="7" /><path d="m16 16 5 5" /></>,
  trash: <path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7" />,
  back: <path d="M20 12H4m7-7-7 7 7 7" />,
  overview: (
    <>
      <rect x="3.75" y="3.75" width="6.25" height="6.25" rx="1.2" />
      <rect x="14" y="3.75" width="6.25" height="6.25" rx="1.2" />
      <rect x="3.75" y="14" width="6.25" height="6.25" rx="1.2" />
      <rect x="14" y="14" width="6.25" height="6.25" rx="1.2" />
    </>
  ),
  users: (
    <>
      <path d="M16 20v-1.6a3.4 3.4 0 0 0-3.4-3.4H7.4A3.4 3.4 0 0 0 4 18.4V20" />
      <circle cx="10" cy="7.5" r="3.5" />
      <path d="M16 4.3a3.5 3.5 0 0 1 0 6.7M20 20v-1.6a3.4 3.4 0 0 0-2.6-3.3" />
    </>
  ),
  userPlus: <><circle cx="9" cy="8" r="3" /><path d="M3 20v-1.5A4.5 4.5 0 0 1 7.5 14h3A4.5 4.5 0 0 1 15 18.5V20M18 8v8M14 12h8" /></>,
  userX: <><circle cx="9" cy="8" r="3" /><path d="M3 20v-1.5A4.5 4.5 0 0 1 7.5 14h3A4.5 4.5 0 0 1 15 18.5V20m1-11 6 6m0-6-6 6" /></>,
  userCheck: <><circle cx="9" cy="8" r="3" /><path d="M3 20v-1.5A4.5 4.5 0 0 1 7.5 14h3A4.5 4.5 0 0 1 15 18.5V20m0-8 2.5 2.5L22 10" /></>,
  shield: (
    <>
      <path d="M12 3 20 6v5.4c0 4.5-3.2 7.7-8 9.6-4.8-1.9-8-5.1-8-9.6V6l8-3Z" />
      <path d="m8.8 12 2.1 2.1 4.5-4.6" />
    </>
  ),
  logout: (
    <>
      <path d="M10 17l5-5-5-5M15 12H3" />
      <path d="M12 3h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5" />
    </>
  ),
  upload: (<><path d="M12 16V4m-4 4 4-4 4 4" /><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4" /></>),
  files: (<><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z" /><path d="M14 3v6h6M8 13h8M8 17h5" /></>),
  history: (<><circle cx="12" cy="12" r="8" /><path d="M12 7.5V12l3 2" /></>),
  metrics: (<><path d="M4 20V10m6 10V4m6 16v-7m4 7H2" /></>),
  plus: <path d="M12 5v14M5 12h14" />,
  refresh: <><path d="M20 7v4h-4M4 17v-4h4" /><path d="M5.5 9a7 7 0 0 1 12-2L20 11M4 13l2.5 4a7 7 0 0 0 12-2" /></>,
  download: <><path d="M12 4v11m-4-4 4 4 4-4" /><path d="M4 17v3h16v-3" /></>,
  edit: <><path d="m4 20 4-.8L19 8.2 15.8 5 4.8 16 4 20Z" /><path d="m14.5 6.3 3.2 3.2" /></>,
  view: <><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z" /><circle cx="12" cy="12" r="2.5" /></>,
  viewOff: <><path d="m3 3 18 18M10 6.2A11 11 0 0 1 12 6c6 0 9.5 6 9.5 6a15 15 0 0 1-3 3.5M6.2 7.2A16 16 0 0 0 2.5 12s3.5 6 9.5 6c.9 0 1.8-.1 2.5-.4" /><path d="M10.2 10.2a2.5 2.5 0 0 0 3.6 3.6" /></>,
  play: <path d="m8 5 11 7-11 7V5Z" />,
  close: <path d="M5 5l14 14M19 5 5 19" />,
  check: <path d="m5 12 4 4L19 6" />,
  deactivate: <><circle cx="12" cy="12" r="8" /><path d="M7 17 17 7" /></>,
  menu: <path d="M4 6h16M4 12h16M4 18h16" />,
  chevron: <path d="m7 14 5-5 5 5" />,
  mail: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="m4 7 8 6 8-6" />
    </>
  ),
  person: (
    <>
      <circle cx="12" cy="8" r="3.5" />
      <path d="M5 20a7 7 0 0 1 14 0" />
    </>
  ),
  model: (
    <>
      <path d="M12 3 3 8l9 5 9-5-9-5Z" />
      <path d="m3 13 9 5 9-5" />
      <path d="m3 17 9 5 9-5" />
    </>
  ),
};

export default function WorkspaceIcon({ name, className = '' }) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      fill="none"
      focusable="false"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth="1.7"
      viewBox="0 0 24 24"
    >
      {iconShapes[name]}
    </svg>
  );
}
