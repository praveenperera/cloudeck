import {
  operatorStatusSchema,
  queueControlsSchema,
  upstreamOperatorStatusSchema
} from '$lib/domain';
import { failure, protocolPayload, response, upstream, workBody } from '$lib/server/cloudeck';
import type { RequestHandler } from './$types';

export const GET: RequestHandler = async (event) => {
  try {
    const queueId = encodeURIComponent(event.params.queueId);
    const [statusResult, controlsResult] = await Promise.all([
      upstream(event, `/v1/status?queue_id=${queueId}`),
      upstream(event, '/v1/work', {
        method: 'POST',
        body: workBody('queue_controls', { queue_id: event.params.queueId })
      })
    ]);
    const status = upstreamOperatorStatusSchema.parse(statusResult.value);
    const controls = protocolPayload(controlsResult.value, 'queue_controls', queueControlsSchema);

    return response(
      { ...status, max_active_leases: controls.max_active_leases },
      operatorStatusSchema
    );
  } catch (error) {
    return failure(error);
  }
};
