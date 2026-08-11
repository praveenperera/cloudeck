<script lang="ts">
  import CircleCheck from '@lucide/svelte/icons/circle-check';
  import CircleX from '@lucide/svelte/icons/circle-x';
  import LoaderCircle from '@lucide/svelte/icons/loader-circle';
  import type { CatalogOperations, QueueOperation } from '$lib/domain';
  import { formatCount, formatTime } from '$lib/format';
  import { Badge } from '$lib/components/ui/badge';
  import { Progress } from '$lib/components/ui/progress';

  let { operations }: { operations: CatalogOperations } = $props();

  const rows = $derived(
    [
      { label: 'Result export', operation: operations.result_export },
      { label: 'GPU cleanup', operation: operations.provider_cleanup }
    ].filter((row): row is { label: string; operation: QueueOperation } => row.operation !== null)
  );

  function percentage(operation: QueueOperation): number {
    if (operation.state === 'completed') return 100;
    return (operation.completed_items / operation.total_items) * 100;
  }

  function completedItems(operation: QueueOperation): number {
    return operation.state === 'completed' ? operation.total_items : operation.completed_items;
  }
</script>

{#if rows.length > 0}
  <div class="grid gap-3" aria-label="Post-processing operations">
    {#each rows as row (row.label)}
      <div class="rounded-lg border p-3">
        <div class="mb-2 flex items-center justify-between gap-3">
          <span class="flex items-center gap-2 text-sm font-medium">
            {#if row.operation.state === 'running'}
              <LoaderCircle class="size-4 animate-spin" />
            {:else if row.operation.state === 'completed'}
              <CircleCheck class="size-4" />
            {:else}
              <CircleX class="text-destructive size-4" />
            {/if}
            {row.label}
          </span>
          <Badge
            variant={row.operation.state === 'failed'
              ? 'destructive'
              : row.operation.state === 'running'
                ? 'default'
                : 'secondary'}
          >
            {row.operation.state === 'running'
              ? 'Running'
              : row.operation.state === 'completed'
                ? 'Complete'
                : 'Failed'}
          </Badge>
        </div>
        <div class="mb-1.5 flex justify-between text-xs">
          <span>{formatCount(completedItems(row.operation))} processed</span>
          <span class="text-muted-foreground">{formatCount(row.operation.total_items)} total</span>
        </div>
        <Progress value={percentage(row.operation)} />
        {#if row.operation.state === 'failed'}
          <p class="text-destructive mt-2 text-xs">{row.operation.message}</p>
        {/if}
        <p class="text-muted-foreground mt-2 text-xs">
          Updated {formatTime(row.operation.updated_at_unix_seconds)}
        </p>
      </div>
    {/each}
  </div>
{/if}
