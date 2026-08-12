import { expect, test, type Page, type Route } from '@playwright/test';

const queueId = '018f3f8a-7e4b-7cc8-9d5f-8a7b6c5d4e3f';
const finishedQueueId = '018f3f8a-7e4b-7cc8-9d5f-8a7b6c5d4e40';
const now = 1_700_000_000;

const status = {
  claim_mode: 'open',
  max_active_leases: 12,
  summary: {
    queue_id: queueId,
    state: 'active',
    total_units: 100,
    pending_units: 44,
    leased_units: 6,
    completed_units: 48,
    failed_units: 2,
    cancelled_units: 0,
    reschedule_count: 1,
    attempt_count: 57,
    active_workers: 1,
    stale_workers: 0,
    aggregate_rate: 4.5,
    eta_seconds: 12
  },
  workers: [
    {
      worker_id: 'worker-1',
      state: 'active',
      last_seen_unix_seconds: now,
      active_unit_id: 'unit-running',
      active_lease_id: 'a'.repeat(32),
      progress: { completed_units: 4, total_units: 10, rate: 1.25 }
    }
  ]
};

const units = {
  queue_id: queueId,
  units: [
    {
      unit_id: 'unit-failed',
      ordinal: 1,
      attempt_count: 2,
      updated_at_unix_seconds: now,
      status: {
        state: 'failed',
        failure: { category: 'handler_failed', reason: 'process exited' }
      }
    }
  ],
  next_after_ordinal: null
};

const catalogEntry = {
  queue_id: queueId,
  label: 'Nightly export',
  registered_at_unix_seconds: now,
  updated_at_unix_seconds: now,
  operations: {
    result_export: {
      state: 'running',
      completed_items: 708,
      total_items: 2_250,
      updated_at_unix_seconds: now
    },
    provider_cleanup: null
  }
};

async function mockApi(
  page: Page,
  mutation?: (route: Route) => Promise<void>,
  leaseLimitMutation?: (route: Route) => Promise<void>,
  statusValue = status
): Promise<void> {
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/queues' && route.request().method() === 'GET') {
      await route.fulfill({
        json: {
          queues: [catalogEntry],
          next_before_queue_id: null
        }
      });
      return;
    }
    if (url.pathname === `/api/queues/${queueId}` && route.request().method() === 'GET') {
      await route.fulfill({ json: catalogEntry });
      return;
    }
    if (url.pathname.endsWith('/status')) {
      await route.fulfill({ json: statusValue });
      return;
    }
    if (url.pathname.endsWith('/units')) {
      await route.fulfill({ json: units });
      return;
    }
    if (url.pathname.endsWith('/requeue') && mutation) {
      await mutation(route);
      return;
    }
    if (url.pathname.endsWith('/max-active-leases') && leaseLimitMutation) {
      await leaseLimitMutation(route);
      return;
    }
    await route.fulfill({ status: 404, json: { error: 'not_found', message: 'Not found' } });
  });
}

test('shows registered queue health', async ({ page }) => {
  await mockApi(page);
  const response = await page.goto('/');

  expect(response?.headers()['cache-control']).toBe('no-store');
  expect(response?.headers()['x-frame-options']).toBe('DENY');
  await expect(page.getByRole('heading', { name: 'CloudDeck queues' })).toBeVisible();
  await expect(page.getByText('Nightly export')).toBeVisible();
  await expect(page.getByText('Claims open')).toBeVisible();
  await expect(page.getByText('48 completed')).toBeVisible();
  await expect(page.getByText('4.5/s')).toBeVisible();
  await expect(page.getByText('Result export')).toBeVisible();
  await expect(page.getByText('708 processed')).toBeVisible();
  await expect(page.getByText('Stale')).toBeVisible();
  await expect(page.getByText(/No progress update for/)).toBeVisible();
});

test('rejects unsafe API requests without same-origin proof', async ({ request }) => {
  const response = await request.post(`/api/queues/${queueId}/cancel`, {
    data: { mutation_id: '01912345-6789-7abc-8def-0123456789ac' }
  });

  expect(response.status()).toBe(403);
  expect(await response.text()).toBe('Request rejected');
  expect(response.headers()['cache-control']).toBe('no-store');
});

test('filters active queues and clears only finished registrations', async ({ page }) => {
  const finishedEntry = {
    ...catalogEntry,
    queue_id: finishedQueueId,
    label: 'Old export',
    operations: { result_export: null, provider_cleanup: null }
  };
  const finishedStatus = {
    claim_mode: 'open',
    max_active_leases: 12,
    summary: {
      ...status.summary,
      queue_id: finishedQueueId,
      state: 'completed',
      pending_units: 0,
      leased_units: 0,
      completed_units: 100,
      failed_units: 0,
      active_workers: 0,
      aggregate_rate: null,
      eta_seconds: null
    },
    workers: []
  };
  let entries = [catalogEntry, finishedEntry];
  let removedQueueId: string | null = null;

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/queues' && route.request().method() === 'GET') {
      await route.fulfill({ json: { queues: entries, next_before_queue_id: null } });
      return;
    }
    if (url.pathname === `/api/queues/${queueId}/status`) {
      await route.fulfill({ json: status });
      return;
    }
    if (url.pathname === `/api/queues/${finishedQueueId}/status`) {
      await route.fulfill({ json: finishedStatus });
      return;
    }
    if (
      url.pathname === `/api/queues/${finishedQueueId}` &&
      route.request().method() === 'DELETE'
    ) {
      removedQueueId = finishedQueueId;
      entries = [catalogEntry];
      await route.fulfill({ json: { queue_id: finishedQueueId, removed: true } });
      return;
    }
    await route.fulfill({ status: 404, json: { error: 'not_found', message: 'Not found' } });
  });
  await page.goto('/');

  await expect(page.getByText('Old export')).toBeVisible();
  await page.getByText('Active only', { exact: true }).click();
  await expect(page.getByText('Old export')).toBeHidden();
  await expect(page.getByText('Nightly export')).toBeVisible();

  await page.getByText('Active only', { exact: true }).click();
  await page.getByRole('button', { name: 'Clear finished (1)' }).click();
  await expect(page.getByText('Queue results remain in storage.')).toBeVisible();
  await page.getByRole('button', { name: 'Clear 1 queue' }).click();

  await expect.poll(() => removedQueueId).toBe(finishedQueueId);
  await expect(page.getByText('Old export')).toBeHidden();
});

test('does not classify a queue from a stale status', async ({ page }) => {
  let statusRequests = 0;
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/queues') {
      await route.fulfill({ json: { queues: [catalogEntry], next_before_queue_id: null } });
      return;
    }
    if (url.pathname === `/api/queues/${queueId}/status`) {
      statusRequests += 1;
      if (statusRequests === 1) {
        await route.fulfill({ json: status });
      } else {
        await route.fulfill({
          status: 503,
          json: {
            error: 'upstream_unavailable',
            message: 'Queue status is not available.',
            retryable: true,
            outcome_unknown: false
          }
        });
      }
      return;
    }
    await route.fulfill({ status: 404, json: { error: 'not_found', message: 'Not found' } });
  });
  await page.goto('/');
  await expect(page.getByText('48 completed')).toBeVisible();

  await page.getByRole('button', { name: 'Refresh' }).click();

  await expect(page.getByText('Queue status is stale')).toBeVisible();
  await page.getByText('Active only', { exact: true }).click();
  await expect(page.getByText('Nightly export')).toBeHidden();
});

test('shows when new claims are paused', async ({ page }) => {
  await mockApi(page, undefined, undefined, { ...status, claim_mode: 'paused' });
  await page.goto(`/queues/${queueId}`);

  await expect(page.getByText('Claims paused')).toBeVisible();
});

test('selects and requeues a failed unit', async ({ page }) => {
  let requestBody: unknown;
  await mockApi(page, async (route) => {
    requestBody = route.request().postDataJSON();
    await route.fulfill({
      json: { mutation_id: (requestBody as { mutation_id: string }).mutation_id, requeued_units: 1 }
    });
  });
  await page.goto(`/queues/${queueId}`);

  await expect(page.getByText('Work units', { exact: true })).toBeVisible();
  await page.getByRole('checkbox', { name: 'Select unit-failed' }).click();
  await page.getByRole('button', { name: 'Requeue selected' }).click();

  await expect.poll(() => requestBody).not.toBeUndefined();
  expect(requestBody).toMatchObject({ unit_ids: ['unit-failed'] });
  expect((requestBody as { mutation_id: string }).mutation_id).toMatch(
    /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
  );
});

test('changes the active lease limit for a running queue', async ({ page }) => {
  const currentStatus = { ...status, max_active_leases: 4 };
  let requestBody: unknown;
  await mockApi(
    page,
    undefined,
    async (route) => {
      requestBody = route.request().postDataJSON();
      currentStatus.max_active_leases = 8;
      await route.fulfill({
        json: {
          mutation_id: (requestBody as { mutation_id: string }).mutation_id,
          max_active_leases: 8
        }
      });
    },
    currentStatus
  );
  await page.goto(`/queues/${queueId}`);

  await page.getByRole('button', { name: 'Lease limit: 4' }).click();
  await expect(page.getByText('A lower limit does not stop current leases.')).toBeVisible();
  await page.getByLabel('Maximum active leases').fill('8');
  await page.getByRole('button', { name: 'Save limit' }).click();

  await expect.poll(() => requestBody).not.toBeUndefined();
  expect(requestBody).toMatchObject({ max_active_leases: 8 });
  expect((requestBody as { mutation_id: string }).mutation_id).toMatch(
    /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
  );
  await expect(page.getByRole('button', { name: 'Lease limit: 8' })).toBeVisible();
});
