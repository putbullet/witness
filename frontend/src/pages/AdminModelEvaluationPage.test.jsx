import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router';
import { beforeEach, expect, it, vi } from 'vitest';
import AdminModelEvaluationPage from './AdminModelEvaluationPage.jsx';
import { getModelEvaluations } from '../services/modelEvaluationService.js';

vi.mock('../services/modelEvaluationService.js', () => ({ getModelEvaluations: vi.fn() }));
vi.mock('../components/layout/UserPageShell.jsx', () => ({
  default: ({ title, children }) => <main><h1>{title}</h1>{children}</main>,
}));

const sampleResponse = {
  hasRegisteredModels: true,
  selectedVersion: {
    id: '1b1ba02e-a508-5a93-a034-035c9e9e0956',
    version: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
    algorithm: 'CATBOOST',
    active: true,
    decisionThreshold: 0.54,
    createdAt: '2026-12-17T04:07:00Z',
  },
  availableVersions: [
    {
      id: '1b1ba02e-a508-5a93-a034-035c9e9e0956',
      version: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
      algorithm: 'CATBOOST',
      active: true,
      decisionThreshold: 0.54,
      createdAt: '2026-12-17T04:07:00Z',
    },
  ],
  evaluations: [
    {
      evaluationId: '58e73b7c-7ed6-5dd4-acee-fc7d79d3158d',
      modelVersionId: '1b1ba02e-a508-5a93-a034-035c9e9e0956',
      modelVersion: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0',
      datasetName: 'WITNESS Multi-Source Disjoint PCAP Corpus',
      datasetVersion: '1.2.0',
      splitStrategy: 'group_shuffle_split(group_id)',
      decisionThreshold: 0.54,
      evaluatedAt: '2026-12-17T04:07:00Z',
      totalEvaluated: 28823,
      confusionMatrix: {
        labels: ['ATTACK', 'BENIGN'],
        positiveClass: 'ATTACK',
        matrix: [[21314, 4398], [15, 3096]],
        truePositive: 21314,
        falseNegative: 4398,
        falsePositive: 15,
        trueNegative: 3096,
      },
      metrics: {
        accuracy: 0.8468931061999098,
        precision: 0.9992967321487177,
        recall: 0.8289514623522091,
        f1Score: 0.9061882187878659,
        macroF1: 0.745031874599025,
        weightedF1: 0.8713995162397977,
        balancedAccuracy: 0.9120649307903765,
        specificity: 0.9951783992285439,
        falsePositiveRate: 0.0048216007714561235,
        falseNegativeRate: 0.1710485376477909,
        rocAuc: 0.9232242212379663,
        prAuc: 0.9905989444512383,
      },
      perClass: [
        { label: 'ATTACK', precision: 0.9992967321487177, recall: 0.8289514623522091, f1Score: 0.9061882187878659, support: 25712 },
        { label: 'BENIGN', precision: 0.41313050440352284, recall: 0.9951783992285439, f1Score: 0.5838755304101839, support: 3111 },
      ],
      protocol: {
        partition: 'test',
        randomSeed: 30,
        trainRows: 87042,
        validationRows: 40338,
        testRows: 28823,
        groupColumn: 'group_id',
        calibrationMethod: 'none',
        calibrationMetrics: {},
      },
      limitations: ['Scores reflect uncalibrated model output (calibration method: none), not calibrated intrusion probabilities.'],
    },
  ],
};

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/admin/evaluations']}>
      <Routes>
        <Route path="/admin" element={<Outlet context={{ role: 'ADMIN' }} />}>
          <Route path="evaluations" element={<AdminModelEvaluationPage />} />
        </Route>
        <Route path="/login" element={<h1>Sign in</h1>} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => vi.resetAllMocks());

it('renders verified metrics, confusion matrix orientation, and per-class support', async () => {
  getModelEvaluations.mockResolvedValue(sampleResponse);
  renderPage();

  expect(await screen.findByRole('heading', { name: 'WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0' })).toBeInTheDocument();
  expect(screen.getByText('84.69%')).toBeInTheDocument();
  expect(screen.getByText('0.74503')).toBeInTheDocument();
  expect(screen.getByText('0.92322')).toBeInTheDocument();

  const cmSection = screen.getByRole('region', { name: 'Confusion matrix' });
  const [, attackRow, benignRow] = within(cmSection).getAllByRole('row');
  for (const [row, column, count, label] of [
    [attackRow, 0, 21314, 'TP'], [attackRow, 1, 4398, 'FN'],
    [benignRow, 0, 15, 'FP'], [benignRow, 1, 3096, 'TN'],
  ]) {
    const cell = within(row).getAllByRole('cell')[column];
    expect(Number(cell.textContent.replace(/\D/g, ''))).toBe(count);
    expect(cell).toHaveTextContent(label);
  }
  expect(within(cmSection).getByText(/Positive class:/i)).toBeInTheDocument();
});

it('displays Unavailable instead of zero for null metrics and handles empty evaluations', async () => {
  const nullEval = structuredClone(sampleResponse);
  nullEval.evaluations[0].metrics.rocAuc = null;
  nullEval.evaluations[0].metrics.prAuc = null;
  getModelEvaluations.mockResolvedValueOnce(nullEval);
  renderPage();

  expect(await screen.findAllByText('Unavailable')).toHaveLength(2);

  getModelEvaluations.mockResolvedValueOnce({
    ...sampleResponse,
    evaluations: [],
  });
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText(/No evaluation records are persisted/)).toBeInTheDocument();
});

it('shows error banner and redirects on 401 session expiry', async () => {
  getModelEvaluations.mockRejectedValueOnce(new Error('Unable to load model evaluation metrics.'));
  renderPage();
  expect(await screen.findByRole('alert')).toHaveTextContent('Unable to load model evaluation metrics.');

  getModelEvaluations.mockRejectedValueOnce(Object.assign(new Error('Expired'), { status: 401 }));
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
});
