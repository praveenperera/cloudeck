<script lang="ts">
  import { onMount } from 'svelte';
  import { SvelteURLSearchParams } from 'svelte/reactivity';
  import { page } from '$app/state';
  import ArrowLeft from '@lucide/svelte/icons/arrow-left';
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import CirclePause from '@lucide/svelte/icons/circle-pause';
  import CirclePlay from '@lucide/svelte/icons/circle-play';
  import Gauge from '@lucide/svelte/icons/gauge';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import Search from '@lucide/svelte/icons/search';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import { v7 as uuidv7 } from 'uuid';
  import { ApiFailure, apiRequest } from '$lib/api';
  import {
    catalogEntrySchema,
    claimModeSetOutcomeSchema,
    maxActiveLeasesSetOutcomeSchema,
    mutationReceiptSchema,
    operatorStatusSchema,
    requeueOutcomeSchema,
    unitInspectionSchema,
    unitSummaryPageSchema,
    type CatalogEntry,
    type ClaimMode,
    type OperatorStatus,
    type UnitInspection,
    type UnitState,
    type UnitSummary,
    type UnitSummaryPage
  } from '$lib/domain';
  import {
    createPendingMutation,
    matchesMutationIntent,
    parsePendingMutation,
    pendingMutationBody,
    pendingMutationPath,
    type MutationIntent,
    type PendingMutation
  } from '$lib/pending-mutation';
  import { acceptsClaimModeChange, isTerminalQueueState } from '$lib/queue-triage';
  import {
    formatCount,
    formatDuration,
    formatRate,
    formatTime,
    shortId,
    titleCase
  } from '$lib/format';
  import { Alert, AlertDescription, AlertTitle } from '$lib/components/ui/alert';
  import * as AlertDialog from '$lib/components/ui/alert-dialog';
  import { Badge, type BadgeVariant } from '$lib/components/ui/badge';
  import { Button } from '$lib/components/ui/button';
  import * as Card from '$lib/components/ui/card';
  import { Checkbox } from '$lib/components/ui/checkbox';
  import * as Dialog from '$lib/components/ui/dialog';
  import { Input } from '$lib/components/ui/input';
  import { Progress } from '$lib/components/ui/progress';
  import { Separator } from '$lib/components/ui/separator';
  import * as Sheet from '$lib/components/ui/sheet';
  import { Skeleton } from '$lib/components/ui/skeleton';
  import CopyIdButton from '$lib/components/copy-id-button.svelte';
  import QueueOperations from '$lib/components/queue-operations.svelte';
  import QueueStateBadge from '$lib/components/queue-state-badge.svelte';
  import * as Table from '$lib/components/ui/table';

  const queueId = page.params.queueId as string;
  const allStates: UnitState[] = ['pending', 'leased', 'completed', 'failed', 'cancelled'];
  const pageSize = 50;
  const pendingKey = `cloudeck:pending-mutation:${queueId}`;

  let status = $state<OperatorStatus | null>(null);
  let catalogEntry = $state<CatalogEntry | null>(null);
  let units = $state<UnitSummaryPage | null>(null);
  let selected = $state<string[]>([]);
  let filters = $state<UnitState[]>([]);
  let afterOrdinal = $state<number | null>(null);
  let history = $state<Array<number | null>>([]);
  let loading = $state(true);
  let unitsLoading = $state(true);
  let refreshing = $state(false);
  let error = $state<string | null>(null);
  let lastUpdated = $state<Date | null>(null);
  let inspection = $state<UnitInspection | null>(null);
  let inspectionOpen = $state(false);
  let inspectionLoading = $state(false);
  let actionError = $state<string | null>(null);
  let actionUnknown = $state(false);
  let mutating = $state(false);
  let cancelOpen = $state(false);
  let leaseLimitOpen = $state(false);
  let leaseLimitValue = $state(1);

  function unitVariant(state: UnitState): BadgeVariant {
    if (state === 'failed') return 'destructive';
    if (state === 'completed') return 'secondary';
    if (state === 'leased') return 'default';
    return 'outline';
  }

  function completion(): number {
    if (!status || status.summary.total_units === 0) return 0;
    return (status.summary.completed_units / status.summary.total_units) * 100;
  }

  // CloudDeck stores the claim mode and the lease limit only while a queue can
  // still run work: an active queue, or a failed queue that a requeue revives
  function controlsAreEditable(): boolean {
    return status !== null && acceptsClaimModeChange(status.summary.state);
  }

  // a terminal queue that no requeue can revive has no claim to control, so the
  // page states the mode instead of offering a control with no effect
  function claimControlIsUseful(): boolean {
    return (
      status !== null && (!isTerminalQueueState(status.summary.state) || controlsAreEditable())
    );
  }

  function claimModeHint(): string {
    if (status === null) return '';
    if (status.summary.state === 'cancelling') {
      return 'CloudDeck is cancelling this queue. New claims cannot start work.';
    }
    if (status.summary.state === 'failed') {
      return 'This queue is failed. The mode applies after you requeue failed units.';
    }
    if (status.claim_mode === 'paused') {
      return 'New claims wait. Leases already in progress continue.';
    }

    return 'Workers can claim work up to the active lease limit.';
  }

  function leaseLimitIsValid(): boolean {
    return Number.isInteger(leaseLimitValue) && leaseLimitValue >= 1 && leaseLimitValue <= 100_000;
  }

  function openLeaseLimit(): void {
    const pending = parsePendingMutation(sessionStorage.getItem(pendingKey));
    leaseLimitValue =
      pending?.action === 'set_max_active_leases'
        ? pending.max_active_leases
        : (status?.max_active_leases ?? 1);
    leaseLimitOpen = true;
  }

  function toggleFilter(state: UnitState): void {
    filters = filters.includes(state)
      ? filters.filter((current) => current !== state)
      : [...filters, state];
    history = [];
    afterOrdinal = null;
    selected = [];
    void loadUnits();
  }

  function toggleSelected(unitId: string): void {
    selected = selected.includes(unitId)
      ? selected.filter((current) => current !== unitId)
      : [...selected, unitId];
  }

  function togglePage(): void {
    const eligible = units?.units.filter((unit) => unit.status.state === 'failed') ?? [];
    const everySelected =
      eligible.length > 0 && eligible.every((unit) => selected.includes(unit.unit_id));
    selected = everySelected
      ? selected.filter((unitId) => !eligible.some((unit) => unit.unit_id === unitId))
      : [...new Set([...selected, ...eligible.map((unit) => unit.unit_id)])];
  }

  async function loadStatus(): Promise<void> {
    try {
      status = await apiRequest(`/api/queues/${queueId}/status`, operatorStatusSchema);
      error = null;
      lastUpdated = new Date();
    } catch (cause) {
      error = cause instanceof Error ? cause.message : 'Queue status is not available.';
    } finally {
      loading = false;
    }
  }

  async function loadCatalogEntry(): Promise<void> {
    try {
      catalogEntry = await apiRequest(`/api/queues/${queueId}`, catalogEntrySchema);
    } catch (cause) {
      error = cause instanceof Error ? cause.message : 'Queue operation status is not available.';
    }
  }

  async function loadUnits(): Promise<void> {
    unitsLoading = true;
    const query = new SvelteURLSearchParams({ limit: String(pageSize) });
    if (filters.length > 0) query.set('states', filters.join(','));
    if (afterOrdinal !== null) query.set('after_ordinal', String(afterOrdinal));
    try {
      units = await apiRequest(
        `/api/queues/${queueId}/units?${query.toString()}`,
        unitSummaryPageSchema
      );
    } catch (cause) {
      error = cause instanceof Error ? cause.message : 'Work units are not available.';
    } finally {
      unitsLoading = false;
    }
  }

  async function refresh(): Promise<void> {
    refreshing = true;
    await Promise.all([loadStatus(), loadCatalogEntry(), loadUnits()]);
    refreshing = false;
  }

  async function nextPage(): Promise<void> {
    const next = units?.next_after_ordinal;
    if (next === null || next === undefined) return;
    history = [...history, afterOrdinal];
    afterOrdinal = next;
    selected = [];
    await loadUnits();
  }

  async function previousPage(): Promise<void> {
    const previous = history.at(-1);
    if (previous === undefined) return;
    history = history.slice(0, -1);
    afterOrdinal = previous;
    selected = [];
    await loadUnits();
  }

  async function inspectUnit(unit: UnitSummary): Promise<void> {
    inspectionOpen = true;
    inspectionLoading = true;
    inspection = null;
    try {
      inspection = await apiRequest(
        `/api/queues/${queueId}/units/${encodeURIComponent(unit.unit_id)}?event_limit=64`,
        unitInspectionSchema
      );
    } catch (cause) {
      actionError = cause instanceof Error ? cause.message : 'Unit details are not available.';
      inspectionOpen = false;
    } finally {
      inspectionLoading = false;
    }
  }

  async function sendPendingMutation(pending: PendingMutation): Promise<boolean> {
    actionError = null;
    actionUnknown = false;
    mutating = true;
    sessionStorage.setItem(pendingKey, JSON.stringify(pending));

    try {
      const path = pendingMutationPath(pending, queueId);
      const init = { method: 'POST', body: JSON.stringify(pendingMutationBody(pending)) };
      switch (pending.action) {
        case 'cancel':
          await apiRequest(path, mutationReceiptSchema, init);
          break;
        case 'requeue':
          await apiRequest(path, requeueOutcomeSchema, init);
          break;
        case 'set_max_active_leases':
          await apiRequest(path, maxActiveLeasesSetOutcomeSchema, init);
          break;
        case 'set_claim_mode':
          await apiRequest(path, claimModeSetOutcomeSchema, init);
          break;
      }
      sessionStorage.removeItem(pendingKey);
      return true;
    } catch (cause) {
      if (cause instanceof ApiFailure && cause.detail.outcome_unknown) {
        actionUnknown = true;
      } else {
        sessionStorage.removeItem(pendingKey);
      }
      actionError = cause instanceof Error ? cause.message : 'The operation did not complete.';
      return false;
    } finally {
      mutating = false;
    }
  }

  async function runMutation(intent: MutationIntent): Promise<boolean> {
    const stored = sessionStorage.getItem(pendingKey);
    const pending = parsePendingMutation(stored);
    if (stored !== null && pending === null) sessionStorage.removeItem(pendingKey);
    if (pending && !matchesMutationIntent(pending, intent)) {
      actionError =
        'Another operation has an unknown outcome. Retry that operation before you start a new one.';
      actionUnknown = true;
      return false;
    }

    return sendPendingMutation(pending ?? createPendingMutation(intent, uuidv7()));
  }

  async function retryPendingMutation(): Promise<void> {
    const pending = parsePendingMutation(sessionStorage.getItem(pendingKey));
    if (!pending) {
      sessionStorage.removeItem(pendingKey);
      actionUnknown = false;
      actionError = null;
      return;
    }
    if (!(await sendPendingMutation(pending))) return;

    selected = [];
    cancelOpen = false;
    leaseLimitOpen = false;
    await refresh();
  }

  async function requeueSelected(): Promise<void> {
    if (!(await runMutation({ action: 'requeue', unit_ids: selected }))) return;
    selected = [];
    await refresh();
  }

  async function cancelQueue(): Promise<void> {
    if (!(await runMutation({ action: 'cancel' }))) return;
    cancelOpen = false;
    await refresh();
  }

  async function setClaimMode(claimMode: ClaimMode): Promise<void> {
    if (!(await runMutation({ action: 'set_claim_mode', claim_mode: claimMode }))) return;

    await loadStatus();
  }

  async function setLeaseLimit(): Promise<void> {
    if (!leaseLimitIsValid()) return;
    if (
      !(await runMutation({
        action: 'set_max_active_leases',
        max_active_leases: leaseLimitValue
      }))
    ) {
      return;
    }

    leaseLimitOpen = false;
    await loadStatus();
  }

  onMount(() => {
    void refresh();
    const pending = parsePendingMutation(sessionStorage.getItem(pendingKey));
    if (pending) {
      actionUnknown = true;
      actionError = 'A previous operation has an unknown outcome.';
      if (pending.action === 'set_max_active_leases') {
        leaseLimitValue = pending.max_active_leases;
      }
    } else {
      sessionStorage.removeItem(pendingKey);
    }
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void Promise.all([loadStatus(), loadCatalogEntry()]);
      }
    }, 2_000);
    return () => window.clearInterval(timer);
  });
</script>

<svelte:head>
  <title>{catalogEntry?.label ?? shortId(queueId)} · CloudDeck</title>
  <meta name="description" content="Inspect a CloudDeck queue, workers, and work units." />
</svelte:head>

<main class="mx-auto min-h-screen max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
  <header class="mb-8">
    <Button href="/" variant="ghost" class="mb-4 -ml-2"><ArrowLeft /> All queues</Button>
    <div class="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
      <div class="min-w-0">
        <div class="flex items-center gap-3">
          <h1 class="truncate text-3xl font-semibold tracking-tight">
            {catalogEntry?.label ?? 'Queue'}
          </h1>
          {#if status}
            <QueueStateBadge state={status.summary.state} />
          {/if}
        </div>
        <div class="mt-2 flex items-center gap-1">
          <p class="text-muted-foreground font-mono text-xs break-all">{queueId}</p>
          <CopyIdButton value={queueId} />
        </div>
        {#if status && claimControlIsUseful()}
          <p class="mt-2 text-xs">
            <span class="font-medium">
              {status.claim_mode === 'paused' ? 'Claims paused' : 'Claims open'}
            </span>
            <span class="text-muted-foreground">· {claimModeHint()}</span>
          </p>
        {/if}
        <p class="text-muted-foreground mt-2 text-xs">
          {lastUpdated
            ? `Status updated ${lastUpdated.toLocaleTimeString()}`
            : 'Waiting for status'}
        </p>
      </div>
      <div class="flex flex-wrap gap-2">
        <Button variant="outline" onclick={() => void refresh()} disabled={refreshing}>
          <RefreshCw class={refreshing ? 'animate-spin' : undefined} /> Refresh
        </Button>
        {#if status && claimControlIsUseful()}
          {@const nextClaimMode = status.claim_mode === 'paused' ? 'open' : 'paused'}
          <Button
            variant="outline"
            onclick={() => void setClaimMode(nextClaimMode)}
            disabled={!controlsAreEditable() || mutating}
            title={claimModeHint()}
          >
            {#if nextClaimMode === 'open'}
              <CirclePlay /> Resume claims
            {:else}
              <CirclePause /> Pause claims
            {/if}
          </Button>
        {/if}
        <Button
          variant="outline"
          onclick={openLeaseLimit}
          disabled={!controlsAreEditable() || mutating}
        >
          <Gauge /> Lease limit: {status?.max_active_leases ?? '—'}
        </Button>
        <AlertDialog.Root bind:open={cancelOpen}>
          <AlertDialog.Trigger>
            {#snippet child({ props })}
              <Button
                {...props}
                variant="destructive"
                disabled={status?.summary.state !== 'active'}
              >
                <TriangleAlert /> Cancel queue
              </Button>
            {/snippet}
          </AlertDialog.Trigger>
          <AlertDialog.Content>
            <AlertDialog.Header>
              <AlertDialog.Title>Cancel this queue?</AlertDialog.Title>
              <AlertDialog.Description>
                CloudDeck stops new leases and cancels pending work. Active leases enter
                cancellation.
              </AlertDialog.Description>
            </AlertDialog.Header>
            <AlertDialog.Footer>
              <AlertDialog.Cancel>Keep running</AlertDialog.Cancel>
              <Button variant="destructive" onclick={() => void cancelQueue()} disabled={mutating}>
                {mutating ? 'Cancelling…' : 'Cancel queue'}
              </Button>
            </AlertDialog.Footer>
          </AlertDialog.Content>
        </AlertDialog.Root>
      </div>
    </div>
  </header>

  {#if error}
    <Alert variant="destructive" class="mb-6">
      <AlertTitle>Some data is stale</AlertTitle>
      <AlertDescription>{error} The last successful data remains visible.</AlertDescription>
    </Alert>
  {/if}
  {#if actionError}
    <Alert variant={actionUnknown ? 'destructive' : 'default'} class="mb-6">
      <AlertTitle>{actionUnknown ? 'Operation outcome is unknown' : 'Operation failed'}</AlertTitle>
      <AlertDescription class="flex flex-wrap items-center justify-between gap-3">
        <span>{actionError}</span>
        {#if actionUnknown}
          <Button
            size="sm"
            variant="outline"
            onclick={() => void retryPendingMutation()}
            disabled={mutating}
          >
            Retry operation
          </Button>
        {/if}
      </AlertDescription>
    </Alert>
  {/if}

  {#if loading}
    <div class="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {#each [1, 2, 3, 4] as item (item)}<Skeleton class="h-28 rounded-xl" />{/each}
    </div>
  {:else if status}
    <div class="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
      <Card.Root>
        <Card.Header
          ><Card.Description>Completed</Card.Description><Card.Title
            >{formatCount(status.summary.completed_units)} / {formatCount(
              status.summary.total_units
            )}</Card.Title
          ></Card.Header
        >
        <Card.Content><Progress value={completion()} /></Card.Content>
      </Card.Root>
      <Card.Root
        ><Card.Header
          ><Card.Description>Remaining</Card.Description><Card.Title
            >{formatCount(status.summary.pending_units + status.summary.leased_units)}</Card.Title
          ></Card.Header
        ><Card.Content class="text-muted-foreground text-sm"
          >{formatCount(status.summary.leased_units)} leased</Card.Content
        ></Card.Root
      >
      <Card.Root
        ><Card.Header
          ><Card.Description>Aggregate rate</Card.Description><Card.Title
            >{formatRate(status.summary.aggregate_rate)}</Card.Title
          ></Card.Header
        ><Card.Content class="text-muted-foreground text-sm"
          >ETA {formatDuration(status.summary.eta_seconds)}</Card.Content
        ></Card.Root
      >
      <Card.Root
        ><Card.Header
          ><Card.Description>Workers</Card.Description><Card.Title
            >{formatCount(status.summary.active_workers)} active</Card.Title
          ></Card.Header
        ><Card.Content class="text-muted-foreground text-sm"
          >{formatCount(status.summary.stale_workers)} stale</Card.Content
        ></Card.Root
      >
    </div>

    <Card.Root class="mb-6">
      <Card.Header
        ><Card.Title>Workers</Card.Title><Card.Description
          >Current leases and worker-reported progress</Card.Description
        ></Card.Header
      >
      <Card.Content class="overflow-x-auto p-0">
        <Table.Root>
          <Table.Header
            ><Table.Row
              ><Table.Head>Worker</Table.Head><Table.Head>State</Table.Head><Table.Head
                >Active unit</Table.Head
              ><Table.Head>Progress</Table.Head><Table.Head>Last seen</Table.Head></Table.Row
            ></Table.Header
          >
          <Table.Body>
            {#if status.workers.length === 0}
              <Table.Row
                ><Table.Cell colspan={5} class="text-muted-foreground h-20 text-center"
                  >No workers have reported status.</Table.Cell
                ></Table.Row
              >
            {:else}
              {#each status.workers as worker (worker.worker_id)}
                <Table.Row>
                  <Table.Cell class="font-medium">{worker.worker_id}</Table.Cell>
                  <Table.Cell
                    ><Badge variant={worker.state === 'active' ? 'default' : 'outline'}
                      >{titleCase(worker.state)}</Badge
                    ></Table.Cell
                  >
                  <Table.Cell class="font-mono text-xs">{worker.active_unit_id ?? '—'}</Table.Cell>
                  <Table.Cell
                    >{worker.progress
                      ? `${formatCount(worker.progress.completed_units)} · ${formatRate(worker.progress.rate)}`
                      : '—'}</Table.Cell
                  >
                  <Table.Cell class="whitespace-nowrap"
                    >{formatTime(worker.last_seen_unix_seconds)}</Table.Cell
                  >
                </Table.Row>
              {/each}
            {/if}
          </Table.Body>
        </Table.Root>
      </Card.Content>
    </Card.Root>

    {#if catalogEntry}
      <Card.Root class="mb-6">
        <Card.Header>
          <Card.Title>Post-processing</Card.Title>
          <Card.Description
            >Result export and GPU cleanup reported by the controller</Card.Description
          >
        </Card.Header>
        <Card.Content>
          {#if catalogEntry.operations.result_export || catalogEntry.operations.provider_cleanup}
            <QueueOperations operations={catalogEntry.operations} />
          {:else}
            <p class="text-muted-foreground text-sm">No post-processing operation was reported.</p>
          {/if}
        </Card.Content>
      </Card.Root>
    {/if}
  {/if}

  <Card.Root>
    <Card.Header class="gap-4 lg:flex-row lg:items-end lg:justify-between">
      <div>
        <Card.Title>Work units</Card.Title><Card.Description
          >Filter, inspect, and requeue failed units</Card.Description
        >
      </div>
      <div class="flex flex-wrap gap-2">
        {#each allStates as state (state)}
          <Button
            size="sm"
            variant={filters.includes(state) ? 'secondary' : 'outline'}
            onclick={() => toggleFilter(state)}>{titleCase(state)}</Button
          >
        {/each}
      </div>
    </Card.Header>
    <Card.Content class="p-0">
      {#if selected.length > 0}
        <div
          class="bg-muted/40 flex flex-wrap items-center justify-between gap-3 border-y px-4 py-3"
        >
          <span class="text-sm font-medium"
            >{selected.length} failed {selected.length === 1 ? 'unit' : 'units'} selected</span
          >
          <Button size="sm" onclick={() => void requeueSelected()} disabled={mutating}
            ><RotateCcw /> {mutating ? 'Requeuing…' : 'Requeue selected'}</Button
          >
        </div>
      {/if}
      <div class="overflow-x-auto">
        <Table.Root>
          <Table.Header
            ><Table.Row
              ><Table.Head class="w-10"
                ><Checkbox
                  aria-label="Select all failed units on this page"
                  checked={(units?.units.filter((unit) => unit.status.state === 'failed').length ??
                    0) > 0 &&
                    (units?.units
                      .filter((unit) => unit.status.state === 'failed')
                      .every((unit) => selected.includes(unit.unit_id)) ??
                      false)}
                  onclick={togglePage}
                /></Table.Head
              ><Table.Head>Unit</Table.Head><Table.Head>State</Table.Head><Table.Head
                >Attempts</Table.Head
              ><Table.Head>Detail</Table.Head><Table.Head>Updated</Table.Head><Table.Head
                class="text-right"><span class="sr-only">Inspect</span></Table.Head
              ></Table.Row
            ></Table.Header
          >
          <Table.Body>
            {#if unitsLoading}
              {#each [1, 2, 3, 4] as item (item)}<Table.Row
                  ><Table.Cell colspan={7}><Skeleton class="h-7 w-full" /></Table.Cell></Table.Row
                >{/each}
            {:else if !units || units.units.length === 0}
              <Table.Row
                ><Table.Cell colspan={7} class="text-muted-foreground h-24 text-center"
                  >No work units match this filter.</Table.Cell
                ></Table.Row
              >
            {:else}
              {#each units.units as unit (unit.unit_id)}
                <Table.Row>
                  <Table.Cell
                    ><Checkbox
                      aria-label={`Select ${unit.unit_id}`}
                      disabled={unit.status.state !== 'failed'}
                      checked={selected.includes(unit.unit_id)}
                      onclick={() => toggleSelected(unit.unit_id)}
                    /></Table.Cell
                  >
                  <Table.Cell class="font-mono text-xs" title={unit.unit_id}
                    >{shortId(unit.unit_id)}</Table.Cell
                  >
                  <Table.Cell
                    ><Badge variant={unitVariant(unit.status.state)}
                      >{titleCase(unit.status.state)}</Badge
                    ></Table.Cell
                  >
                  <Table.Cell>{unit.attempt_count}</Table.Cell>
                  <Table.Cell class="text-muted-foreground max-w-xs truncate">
                    {#if unit.status.state === 'failed'}{unit.status.failure.reason}
                    {:else if unit.status.state === 'leased'}{unit.status.worker_id} · {formatRate(
                        unit.status.progress.rate
                      )}
                    {:else if unit.status.state === 'completed'}{shortId(unit.status.result_digest)}
                    {:else}—{/if}
                  </Table.Cell>
                  <Table.Cell class="whitespace-nowrap"
                    >{formatTime(unit.updated_at_unix_seconds)}</Table.Cell
                  >
                  <Table.Cell class="text-right"
                    ><Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label={`Inspect ${unit.unit_id}`}
                      onclick={() => void inspectUnit(unit)}><Search /></Button
                    ></Table.Cell
                  >
                </Table.Row>
              {/each}
            {/if}
          </Table.Body>
        </Table.Root>
      </div>
    </Card.Content>
    <Card.Footer class="justify-between border-t">
      <span class="text-muted-foreground text-xs"
        >{history.length === 0 ? 'First page' : `Page ${history.length + 1}`}</span
      >
      <div class="flex gap-2">
        <Button
          size="sm"
          variant="outline"
          onclick={() => void previousPage()}
          disabled={history.length === 0 || unitsLoading}><ChevronLeft /> Previous</Button
        ><Button
          size="sm"
          variant="outline"
          onclick={() => void nextPage()}
          disabled={units?.next_after_ordinal === null || unitsLoading}
          >Next <ChevronRight /></Button
        >
      </div>
    </Card.Footer>
  </Card.Root>
</main>

<Dialog.Root bind:open={leaseLimitOpen}>
  <Dialog.Content class="sm:max-w-md">
    <Dialog.Header>
      <Dialog.Title>Set active lease limit</Dialog.Title>
      <Dialog.Description>
        Set how many workers can hold a lease at the same time. A lower limit does not stop current
        leases. New claims wait until enough leases finish.
      </Dialog.Description>
    </Dialog.Header>
    <div class="grid gap-2 py-2">
      <label for="max-active-leases" class="text-sm font-medium">Maximum active leases</label>
      <Input
        id="max-active-leases"
        type="number"
        min="1"
        max="100000"
        step="1"
        bind:value={leaseLimitValue}
        aria-invalid={!leaseLimitIsValid()}
      />
      <p class="text-muted-foreground text-xs">Enter a whole number from 1 to 100,000.</p>
    </div>
    <Dialog.Footer>
      <Dialog.Close>
        {#snippet child({ props })}
          <Button {...props} variant="outline">Cancel</Button>
        {/snippet}
      </Dialog.Close>
      <Button
        onclick={() => void setLeaseLimit()}
        disabled={!leaseLimitIsValid() || leaseLimitValue === status?.max_active_leases || mutating}
      >
        {mutating ? 'Saving…' : 'Save limit'}
      </Button>
    </Dialog.Footer>
  </Dialog.Content>
</Dialog.Root>

<Sheet.Root bind:open={inspectionOpen}>
  <Sheet.Content class="w-full overflow-y-auto sm:max-w-xl">
    <Sheet.Header
      ><Sheet.Title>Work unit details</Sheet.Title><Sheet.Description
        >{inspection?.unit_id ?? 'Loading unit data'}</Sheet.Description
      ></Sheet.Header
    >
    {#if inspectionLoading}
      <div class="grid gap-3 px-4"><Skeleton class="h-20" /><Skeleton class="h-48" /></div>
    {:else if inspection}
      <div class="grid gap-6 px-4 pb-8">
        <dl class="grid grid-cols-2 gap-4 text-sm">
          <div>
            <dt class="text-muted-foreground">State</dt>
            <dd class="mt-1">
              <Badge variant={unitVariant(inspection.state)}>{titleCase(inspection.state)}</Badge>
            </dd>
          </div>
          <div>
            <dt class="text-muted-foreground">Attempts</dt>
            <dd class="mt-1 font-medium">{inspection.attempt_count}</dd>
          </div>
          {#if inspection.failure_reason}<div class="col-span-2">
              <dt class="text-muted-foreground">Failure</dt>
              <dd class="mt-1">
                {inspection.failure_category
                  ? `${titleCase(inspection.failure_category)}: `
                  : ''}{inspection.failure_reason}
              </dd>
            </div>{/if}
        </dl>
        {#if inspection.result !== null}<div>
            <h3 class="mb-2 text-sm font-medium">Result</h3>
            <pre class="bg-muted max-h-72 overflow-auto rounded-lg p-3 text-xs">{JSON.stringify(
                inspection.result,
                null,
                2
              )}</pre>
          </div>{/if}
        <Separator />
        <div>
          <h3 class="mb-3 text-sm font-medium">Events</h3>
          <ol class="grid gap-4">
            {#each inspection.events as event (event.sequence)}<li class="border-l-2 pl-4">
                <div class="flex justify-between gap-3 text-sm">
                  <span class="font-medium">{titleCase(event.kind)}</span><time
                    class="text-muted-foreground text-xs whitespace-nowrap"
                    >{formatTime(event.observed_at_unix_seconds)}</time
                  >
                </div>
                {#if event.detail}<p class="text-muted-foreground mt-1 text-sm">
                    {event.detail}
                  </p>{/if}
              </li>{/each}
          </ol>
        </div>
      </div>
    {/if}
  </Sheet.Content>
</Sheet.Root>
