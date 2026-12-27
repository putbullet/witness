import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import AdminModelInfoPage from './AdminModelInfoPage.jsx';
import { getCurrentModelInfo } from '../services/modelInfoService.js';

const mockNavigate = vi.fn();
vi.mock('react-router', async () => {
  const actual = await vi.importActual('react-router');
  return { ...actual, useNavigate: () => mockNavigate };
});

vi.mock('../services/modelInfoService.js', () => ({
  getCurrentModelInfo: vi.fn(),
}));

const consistentSample = {
  consistencyStatus: 'CONSISTENT',
  consistencySummary: 'Active PostgreSQL registration and loaded ML engine model match (WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0).',
  expectedModelVersion: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
  activeModel: {
    id: '1b1ba02e-a508-5a93-a034-035c9e9e0956',
    version: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
    algorithm: 'CATBOOST',
    artifactKey: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0.cbm',
    artifactSha256: '12babb773155e4dad88b9779cda8772afdd36786a3ee665bca306cde50ed8221',
    extractorName: 'cicflowmeter',
    extractorVersion: '0.5.0',
    extractorConfig: { profile: 'witness_v1_2' },
    featureCount: 3,
    featureNames: ['Flow Duration', 'Total Fwd Packet', 'is_tcp'],
    preprocessingVersion: 'median-imputer-v1',
    preprocessingSha256: '29b9604b79a26192483ae2cae5ef654f2109c4e1b4aa2c431141d161dbab863a',
    trainingDataset: 'WITNESS Multi-Source Disjoint PCAP Corpus',
    trainingDatasetVersion: '1.2.0',
    decisionThreshold: 0.54,
    active: true,
    createdAt: '2026-12-20T10:00:00Z',
    evaluationCount: 1,
    latestEvaluatedAt: '2026-12-20T10:05:00Z',
  },
  engineStatus: {
    reachable: true,
    status: 'ok',
    modelReady: true,
    modelVersion: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
    analysisPipelineReady: true,
    detail: 'Engine reports an approved model artifact is loaded.',
    checkedAt: '2026-12-27T16:00:00Z',
  },
  registeredVersions: [
    {
      id: '1b1ba02e-a508-5a93-a034-035c9e9e0956',
      version: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
      algorithm: 'CATBOOST',
      trainingDatasetVersion: '1.2.0',
      decisionThreshold: 0.54,
      active: true,
      createdAt: '2026-12-20T10:00:00Z',
      evaluationCount: 1,
    },
  ],
};

function renderPage() {
  return render(
    <MemoryRouter>
      <AdminModelInfoPage />
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

it('displays registered model metadata, engine status, and consistency badge', async () => {
  getCurrentModelInfo.mockResolvedValueOnce(consistentSample);
  renderPage();

  expect(await screen.findByText('Consistent')).toBeInTheDocument();
  const dbSection = screen.getByRole('region', { name: 'Registered PostgreSQL model' });
  expect(within(dbSection).getByText('CATBOOST')).toBeInTheDocument();
  expect(within(dbSection).getByText('0.54')).toBeInTheDocument();
  expect(within(dbSection).getByText(/cicflowmeter v0\.5\.0/)).toBeInTheDocument();

  const engineSection = screen.getByRole('region', { name: 'Live ML engine status' });
  expect(within(engineSection).getAllByText('Ready')).toHaveLength(2);
  expect(within(engineSection).getByText('WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0')).toBeInTheDocument();
});

it('distinguishes version mismatch and refreshes on demand', async () => {
  const mismatch = structuredClone(consistentSample);
  mismatch.consistencyStatus = 'VERSION_MISMATCH';
  mismatch.engineStatus.modelVersion = 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.1.0';
  getCurrentModelInfo.mockResolvedValueOnce(mismatch);

  renderPage();
  expect(await screen.findByText('Version mismatch')).toBeInTheDocument();

  getCurrentModelInfo.mockResolvedValueOnce(consistentSample);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText('Consistent')).toBeInTheDocument();
});

it('redirects to login on 401 session failure', async () => {
  getCurrentModelInfo.mockRejectedValueOnce(Object.assign(new Error('Unauthorized'), { status: 401 }));
  renderPage();

  await vi.waitFor(() => {
    expect(mockNavigate).toHaveBeenCalledWith('/login', { replace: true });
  });
});
