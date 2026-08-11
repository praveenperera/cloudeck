<script lang="ts">
  import { onMount } from 'svelte';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import ServerCog from '@lucide/svelte/icons/server-cog';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import { apiRequest } from '$lib/api';
  import {
    catalogEntrySchema,
    catalogPageSchema,
    catalogRemovalSchema,
    operatorStatusSchema,
    type CatalogPage,
    type ClaimMode,
    type OperatorStatus,
    type QueueState
  } from '$lib/domain';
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
  import { Skeleton } from '$lib/components/ui/skeleton';
  import QueueOperations from '$lib/components/queue-operations.svelte';

  let catalog = $state<CatalogPage | null>(null);
  let statuses = $state<Record<string, OperatorStatus>>({});
  let statusErrors = $state<Record<string, string>>({});
  let loadError = $state<string | null>(null);
  let loading = $state(true);
  let refreshing = $state(false);
  let lastUpdated = $state<Date | null>(null);
  let registerOpen = $state(false);
  let registerQueueId = $state('');
  let registerLabel = $state('');
  let registerError = $state<string | null>(null);
  let registering = $state(false);
  let activeOnly = $state(false);
  let clearing = $state(false);
  let clearError = $state<string | null>(null);

  const finishedQueues = $derived(
    (catalog?.queues ?? []).filter((queue) => {
      if (statusErrors[queue.queue_id]) return false;
      const state = statuses[queue.queue_id]?.summary.state;
      return (
        state === 'completed' ||
        state === 'failed' ||
        state === 'cancelled' ||
        state === 'deadline_exceeded'
      );
    })
  );

  const visibleQueues = $derived(
    activeOnly
      ? (catalog?.queues ?? []).filter((queue) => {
          if (statusErrors[queue.queue_id]) return false;
          const state = statuses[queue.queue_id]?.summary.state;
          return state === 'active' || state === 'cancelling';
        })
      : (catalog?.queues ?? [])
  );

  function stateVariant(state: QueueState): BadgeVariant {
    if (state === 'active') return 'default';
    if (state === 'completed') return 'secondary';
    if (state === 'failed' || state === 'deadline_exceeded') return 'destructive';
    return 'outline';
  }

  function claimModeVariant(mode: ClaimMode): BadgeVariant {
    return mode === 'paused' ? 'secondary' : 'default';
  }

  function completion(status: OperatorStatus): number {
    const { completed_units: complete, total_units: total } = status.summary;
    return total === 0 ? 0 : (complete / total) * 100;
  }

  async function load(): Promise<void> {
    refreshing = true;
    try {
      const nextCatalog = await apiRequest('/api/queues?limit=100', catalogPageSchema);
      catalog = nextCatalog;
      loadError = null;
      const results = await Promise.allSettled(
        nextCatalog.queues.map(async (queue) => ({
          queueId: queue.queue_id,
          status: await apiRequest(`/api/queues/${queue.queue_id}/status`, operatorStatusSchema)
        }))
      );
      const nextErrors: Record<string, string> = {};
      for (const result of results) {
        if (result.status === 'fulfilled') {
          statuses[result.value.queueId] = result.value.status;
          continue;
        }
        const queue = nextCatalog.queues[results.indexOf(result)];
        nextErrors[queue.queue_id] =
          result.reason instanceof Error ? result.reason.message : 'Status is not available.';
      }
      statusErrors = nextErrors;
      lastUpdated = new Date();
    } catch (error) {
      loadError = error instanceof Error ? error.message : 'Queue data is not available.';
    } finally {
      loading = false;
      refreshing = false;
    }
  }

  async function registerQueue(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    registering = true;
    registerError = null;
    try {
      const entry = await apiRequest(
        `/api/queues/${encodeURIComponent(registerQueueId.trim())}`,
        catalogEntrySchema,
        {
          method: 'PUT',
          body: JSON.stringify({ label: registerLabel.trim() || null })
        }
      );
      const queues = catalog?.queues.filter((queue) => queue.queue_id !== entry.queue_id) ?? [];
      catalog = {
        queues: [entry, ...queues],
        next_before_queue_id: catalog?.next_before_queue_id ?? null
      };
      registerOpen = false;
      registerQueueId = '';
      registerLabel = '';
      await load();
    } catch (error) {
      registerError = error instanceof Error ? error.message : 'The queue could not be added.';
    } finally {
      registering = false;
    }
  }

  async function clearFinished(): Promise<void> {
    const queueIds = finishedQueues.map((queue) => queue.queue_id);
    if (queueIds.length === 0) return;

    clearing = true;
    clearError = null;
    const removed: string[] = [];
    const failures: string[] = [];
    for (const queueId of queueIds) {
      try {
        await apiRequest(`/api/queues/${encodeURIComponent(queueId)}`, catalogRemovalSchema, {
          method: 'DELETE'
        });
        removed.push(queueId);
      } catch (error) {
        failures.push(error instanceof Error ? error.message : 'A queue could not be cleared.');
      }
    }

    if (catalog && removed.length > 0) {
      catalog = {
        ...catalog,
        queues: catalog.queues.filter((queue) => !removed.includes(queue.queue_id))
      };
      statuses = Object.fromEntries(
        Object.entries(statuses).filter(([queueId]) => !removed.includes(queueId))
      );
    }
    if (failures.length > 0) {
      clearError = `${failures.length} finished ${failures.length === 1 ? 'queue was' : 'queues were'} not cleared. ${failures[0]}`;
    }
    clearing = false;
    await load();
  }

  onMount(() => {
    void load();
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void load();
    }, 5_000);
    const refreshVisible = () => {
      if (document.visibilityState === 'visible') void load();
    };
    document.addEventListener('visibilitychange', refreshVisible);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', refreshVisible);
    };
  });
</script>

<svelte:head>
  <title>Queues · CloudDeck</title>
  <meta name="description" content="Monitor CloudDeck queues and active workers." />
</svelte:head>

<main class="mx-auto min-h-screen max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
  <header class="mb-8 flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
    <div>
      <div class="text-muted-foreground mb-2 flex items-center gap-2 text-sm font-medium">
        <ServerCog class="size-4" />
        Local operator console
      </div>
      <h1 class="text-3xl font-semibold tracking-tight">CloudDeck queues</h1>
      <p class="text-muted-foreground mt-2 text-sm">
        {#if lastUpdated}
          Updated {lastUpdated.toLocaleTimeString()}
        {:else}
          Waiting for queue data
        {/if}
      </p>
    </div>
    <div class="flex gap-2">
      <Button variant="outline" onclick={() => void load()} disabled={refreshing}>
        <RefreshCw class={refreshing ? 'animate-spin' : undefined} /> Refresh
      </Button>
      <Dialog.Root bind:open={registerOpen}>
        <Dialog.Trigger>
          {#snippet child({ props })}
            <Button {...props}><Plus /> Add queue</Button>
          {/snippet}
        </Dialog.Trigger>
        <Dialog.Content class="sm:max-w-md">
          <form onsubmit={registerQueue}>
            <Dialog.Header>
              <Dialog.Title>Add an existing queue</Dialog.Title>
              <Dialog.Description>
                Register a queue ID so it appears in this console. This does not create a queue.
              </Dialog.Description>
            </Dialog.Header>
            <div class="grid gap-4 py-5">
              <label class="grid gap-2 text-sm font-medium">
                Queue ID
                <Input
                  bind:value={registerQueueId}
                  required
                  autocomplete="off"
                  placeholder="018f3f8a-…"
                />
              </label>
              <label class="grid gap-2 text-sm font-medium">
                Label <span class="text-muted-foreground font-normal">(optional)</span>
                <Input bind:value={registerLabel} maxlength={80} placeholder="Production import" />
              </label>
              {#if registerError}
                <p class="text-destructive text-sm" role="alert">{registerError}</p>
              {/if}
            </div>
            <Dialog.Footer>
              <Button type="submit" disabled={registering || !registerQueueId.trim()}>
                {registering ? 'Adding…' : 'Add queue'}
              </Button>
            </Dialog.Footer>
          </form>
        </Dialog.Content>
      </Dialog.Root>
    </div>
  </header>

  {#if loadError}
    <Alert variant="destructive" class="mb-6">
      <AlertTitle>Queue list is stale</AlertTitle>
      <AlertDescription>{loadError} The last successful data remains visible.</AlertDescription>
    </Alert>
  {/if}

  {#if clearError}
    <Alert variant="destructive" class="mb-6">
      <AlertTitle>Some queues were not cleared</AlertTitle>
      <AlertDescription>{clearError}</AlertDescription>
    </Alert>
  {/if}

  {#if !loading && (catalog?.queues.length ?? 0) > 0}
    <div
      class="bg-muted/40 mb-5 flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3"
    >
      <label class="flex cursor-pointer items-center gap-2 text-sm font-medium">
        <Checkbox checked={activeOnly} onclick={() => (activeOnly = !activeOnly)} />
        Active only
      </label>
      <AlertDialog.Root>
        <AlertDialog.Trigger>
          {#snippet child({ props })}
            <Button {...props} variant="outline" disabled={clearing || finishedQueues.length === 0}>
              <Trash2 />
              {clearing ? 'Clearing…' : `Clear finished (${finishedQueues.length})`}
            </Button>
          {/snippet}
        </AlertDialog.Trigger>
        <AlertDialog.Content>
          <AlertDialog.Header>
            <AlertDialog.Title>Clear finished queues?</AlertDialog.Title>
            <AlertDialog.Description>
              This removes {finishedQueues.length} finished queue
              {finishedQueues.length === 1 ? ' registration' : ' registrations'} from this console. Queue
              results remain in storage.
            </AlertDialog.Description>
          </AlertDialog.Header>
          <AlertDialog.Footer>
            <AlertDialog.Cancel>Keep queues</AlertDialog.Cancel>
            <AlertDialog.Action onclick={() => void clearFinished()}>
              Clear {finishedQueues.length}
              {finishedQueues.length === 1 ? 'queue' : 'queues'}
            </AlertDialog.Action>
          </AlertDialog.Footer>
        </AlertDialog.Content>
      </AlertDialog.Root>
    </div>
  {/if}

  {#if loading}
    <div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3" aria-label="Loading queues">
      {#each [1, 2, 3] as item (item)}
        <Skeleton class="h-64 rounded-xl" />
      {/each}
    </div>
  {:else if catalog?.queues.length === 0}
    <Card.Root class="border-dashed">
      <Card.Content class="flex min-h-72 flex-col items-center justify-center text-center">
        <ServerCog class="text-muted-foreground mb-4 size-10" />
        <Card.Title>No queues are registered</Card.Title>
        <Card.Description class="mt-2 max-w-md">
          New queues appear after initialization. You can also register an existing queue by ID.
        </Card.Description>
        <Button class="mt-5" onclick={() => (registerOpen = true)}><Plus /> Add queue</Button>
      </Card.Content>
    </Card.Root>
  {:else if visibleQueues.length === 0}
    <Card.Root class="border-dashed">
      <Card.Content class="flex min-h-72 flex-col items-center justify-center text-center">
        <ServerCog class="text-muted-foreground mb-4 size-10" />
        <Card.Title>No active queues</Card.Title>
        <Card.Description class="mt-2"
          >Finished queues are hidden by the active filter.</Card.Description
        >
        <Button class="mt-5" variant="outline" onclick={() => (activeOnly = false)}>
          Show all queues
        </Button>
      </Card.Content>
    </Card.Root>
  {:else}
    <div class="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
      {#each visibleQueues as queue (queue.queue_id)}
        {@const status = statuses[queue.queue_id]}
        <Card.Root class="flex min-h-64 flex-col">
          <Card.Header>
            <div class="flex items-start justify-between gap-3">
              <div class="min-w-0">
                <Card.Title class="truncate">{queue.label ?? shortId(queue.queue_id)}</Card.Title>
                <Card.Description class="mt-1 font-mono text-xs" title={queue.queue_id}>
                  {shortId(queue.queue_id)}
                </Card.Description>
              </div>
              {#if status}
                <div class="flex flex-wrap justify-end gap-2">
                  <Badge variant={stateVariant(status.summary.state)}>
                    {titleCase(status.summary.state)}
                  </Badge>
                  <Badge variant={claimModeVariant(status.claim_mode)}>
                    Claims {status.claim_mode}
                  </Badge>
                </div>
              {/if}
            </div>
          </Card.Header>
          <Card.Content class="flex-1">
            {#if status}
              <div class="mb-5">
                <div class="mb-2 flex justify-between text-sm">
                  <span>{formatCount(status.summary.completed_units)} completed</span>
                  <span class="text-muted-foreground"
                    >{formatCount(status.summary.total_units)} total</span
                  >
                </div>
                <Progress value={completion(status)} />
              </div>
              <dl class="grid grid-cols-2 gap-x-4 gap-y-3 text-sm">
                <div>
                  <dt class="text-muted-foreground">Workers</dt>
                  <dd class="mt-0.5 font-medium">{status.summary.active_workers} active</dd>
                </div>
                <div>
                  <dt class="text-muted-foreground">Rate</dt>
                  <dd class="mt-0.5 font-medium">{formatRate(status.summary.aggregate_rate)}</dd>
                </div>
                <div>
                  <dt class="text-muted-foreground">Remaining</dt>
                  <dd class="mt-0.5 font-medium">
                    {formatCount(status.summary.pending_units + status.summary.leased_units)}
                  </dd>
                </div>
                <div>
                  <dt class="text-muted-foreground">ETA</dt>
                  <dd class="mt-0.5 font-medium">{formatDuration(status.summary.eta_seconds)}</dd>
                </div>
              </dl>
              <div class="mt-5">
                <QueueOperations operations={queue.operations} />
              </div>
              {#if statusErrors[queue.queue_id]}
                <Alert variant="destructive" class="mt-5">
                  <AlertTitle>Queue status is stale</AlertTitle>
                  <AlertDescription>{statusErrors[queue.queue_id]}</AlertDescription>
                </Alert>
              {/if}
            {:else}
              <Alert variant="destructive">
                <AlertTitle>Status is not available</AlertTitle>
                <AlertDescription
                  >{statusErrors[queue.queue_id] ?? 'Try again soon.'}</AlertDescription
                >
              </Alert>
            {/if}
          </Card.Content>
          <Card.Footer class="justify-between border-t">
            <span class="text-muted-foreground text-xs">
              Added {formatTime(queue.registered_at_unix_seconds)}
            </span>
            <Button variant="ghost" href={`/queues/${queue.queue_id}`}>
              Open <ArrowRight />
            </Button>
          </Card.Footer>
        </Card.Root>
      {/each}
    </div>
  {/if}
</main>
