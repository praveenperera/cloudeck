import { describe, expect, it } from 'vitest';
import {
  queueClaimControlSchema,
  queueOperationSchema,
  queueOverviewPageSchema,
  unitSummaryPageSchema,
  unitState
} from './domain';
import { formatDuration, shortId } from './format';

const queueId = '018f3f8a-7e4b-7cc8-9d5f-8a7b6c5d4e3f';

describe('queue claim control', () => {
  it('accepts the strict open and paused modes', () => {
    expect(queueClaimControlSchema.parse({ queue_id: queueId, claim_mode: 'open' })).toEqual({
      queue_id: queueId,
      claim_mode: 'open'
    });
    expect(queueClaimControlSchema.parse({ queue_id: queueId, claim_mode: 'paused' })).toEqual({
      queue_id: queueId,
      claim_mode: 'paused'
    });
  });

  it('rejects unknown claim-control fields and modes', () => {
    expect(
      queueClaimControlSchema.safeParse({
        queue_id: queueId,
        claim_mode: 'open',
        extra: true
      }).success
    ).toBe(false);
    expect(
      queueClaimControlSchema.safeParse({ queue_id: queueId, claim_mode: 'closed' }).success
    ).toBe(false);
  });
});

describe('queue operations', () => {
  it('rejects progress above the declared total', () => {
    const parsed = queueOperationSchema.safeParse({
      state: 'running',
      completed_items: 9,
      total_items: 8,
      updated_at_unix_seconds: 1_700_000_000
    });

    expect(parsed.success).toBe(false);
  });
});

describe('queue overviews', () => {
  const entry = {
    queue_id: queueId,
    label: 'Nightly export',
    registered_at_unix_seconds: 1_700_000_000,
    updated_at_unix_seconds: 1_700_000_000,
    operations: { result_export: null, provider_cleanup: null }
  };
  const status = {
    summary: {
      queue_id: queueId,
      state: 'active',
      total_units: 10,
      pending_units: 2,
      leased_units: 1,
      completed_units: 7,
      failed_units: 0,
      cancelled_units: 0,
      reschedule_count: 0,
      attempt_count: 8,
      active_workers: 1,
      stale_workers: 0,
      aggregate_rate: 1,
      eta_seconds: 2
    },
    max_active_leases: 4,
    claim_mode: 'open'
  };

  it('accepts an available minimal status without worker details', () => {
    const page = queueOverviewPageSchema.parse({
      queues: [{ entry, status, status_error: null }],
      next_before_queue_id: null
    });

    expect(page.queues[0].status).toEqual(status);
  });

  it('requires an error when an overview has no status', () => {
    expect(
      queueOverviewPageSchema.safeParse({
        queues: [{ entry, status: null, status_error: null }],
        next_before_queue_id: null
      }).success
    ).toBe(false);
    expect(
      queueOverviewPageSchema.safeParse({
        queues: [{ entry, status, status_error: 'Status is not available.' }],
        next_before_queue_id: null
      }).success
    ).toBe(false);
  });

  it('rejects control characters in status errors', () => {
    expect(
      queueOverviewPageSchema.safeParse({
        queues: [{ entry, status: null, status_error: 'Status\nfailed.' }],
        next_before_queue_id: null
      }).success
    ).toBe(false);
  });

  it('bounds status errors by UTF-8 bytes', () => {
    expect(
      queueOverviewPageSchema.safeParse({
        queues: [{ entry, status: null, status_error: '😀'.repeat(257) }],
        next_before_queue_id: null
      }).success
    ).toBe(false);
  });
});

describe('work unit summaries', () => {
  it('keeps state-specific failure data', () => {
    const page = unitSummaryPageSchema.parse({
      queue_id: queueId,
      units: [
        {
          unit_id: 'unit-42',
          ordinal: 42,
          attempt_count: 3,
          updated_at_unix_seconds: 1_700_000_000,
          status: {
            state: 'failed',
            failure: { category: 'handler_failed', reason: 'exit code 1' }
          }
        }
      ],
      next_after_ordinal: null
    });

    expect(unitState(page.units[0])).toBe('failed');
    expect(page.units[0].status).toEqual({
      state: 'failed',
      failure: { category: 'handler_failed', reason: 'exit code 1' }
    });
  });

  it('rejects a leased unit without lease identity', () => {
    const parsed = unitSummaryPageSchema.safeParse({
      queue_id: queueId,
      units: [
        {
          unit_id: 'unit-42',
          ordinal: 42,
          attempt_count: 1,
          updated_at_unix_seconds: 1_700_000_000,
          status: { state: 'leased', progress: { completed_units: 1, total_units: 2, rate: 1 } }
        }
      ],
      next_after_ordinal: null
    });

    expect(parsed.success).toBe(false);
  });
});

describe('display formatting', () => {
  it('formats durations and compact identities', () => {
    expect(formatDuration(3_661)).toBe('1h 1m');
    expect(shortId('018f3f8a-7e4b-7cc8-9d5f-8a7b6c5d4e3f')).toBe('018f3f8a…5d4e3f');
  });
});
