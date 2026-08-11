import { env } from '$env/dynamic/private';
import { json, type RequestEvent } from '@sveltejs/kit';
import { z, type ZodType } from 'zod';

type Event = Pick<RequestEvent, 'fetch' | 'platform'>;

const DEFAULT_CLOUDECK_API_BASE_URL = 'https://cloudeck.avencera.workers.dev';

export class UpstreamFailure extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly retryable = false,
    readonly outcomeUnknown = false
  ) {
    super(message);
  }
}

function configuration(event: Event): { baseUrl: string; token: string } {
  const baseUrl =
    event.platform?.env?.CLOUDECK_API_BASE_URL ??
    env.CLOUDECK_API_BASE_URL ??
    (import.meta.env.DEV ? DEFAULT_CLOUDECK_API_BASE_URL : undefined);
  const token = event.platform?.env?.CLOUDECK_OPERATOR_TOKEN ?? env.CLOUDECK_OPERATOR_TOKEN;
  if (!baseUrl || !token) {
    throw new UpstreamFailure(
      503,
      'not_configured',
      'Set CLOUDECK_API_BASE_URL and CLOUDECK_OPERATOR_TOKEN before you start the dashboard.'
    );
  }
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new UpstreamFailure(503, 'not_configured', 'CLOUDECK_API_BASE_URL is not a valid URL.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    throw new UpstreamFailure(503, 'not_configured', 'CLOUDECK_API_BASE_URL must be an HTTP URL.');
  }
  if (token.length < 32 || token.length > 256 || /[^\x21-\x7e]/.test(token)) {
    throw new UpstreamFailure(503, 'not_configured', 'CLOUDECK_OPERATOR_TOKEN is not valid.');
  }
  return { baseUrl: url.toString().replace(/\/$/, ''), token };
}

export async function upstream(
  event: Event,
  path: string,
  init: RequestInit = {}
): Promise<{ status: number; value: unknown }> {
  const { baseUrl, token } = configuration(event);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);
  try {
    const response = await event.fetch(`${baseUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${token}`,
        ...(init.body ? { 'content-type': 'application/json' } : {}),
        ...init.headers
      },
      signal: controller.signal
    });
    const value: unknown = await response.json().catch(() => null);
    if (!response.ok) {
      const error = routeErrorSchema.safeParse(value);
      const protocol = protocolErrorSchema.safeParse(value);
      if (error.success) {
        throw new UpstreamFailure(
          response.status,
          error.data.error,
          error.data.message,
          response.status >= 500,
          response.status >= 500 && init.method !== 'GET'
        );
      }
      if (protocol.success) {
        throw new UpstreamFailure(
          response.status,
          protocol.data.payload.code,
          protocol.data.payload.message,
          protocol.data.payload.retryable,
          protocol.data.payload.retryable && init.method !== 'GET'
        );
      }
      throw new UpstreamFailure(
        response.status,
        'invalid_response',
        'CloudDeck returned an unreadable error.',
        response.status >= 500,
        response.status >= 500 && init.method !== 'GET'
      );
    }
    return { status: response.status, value };
  } catch (error) {
    if (error instanceof UpstreamFailure) throw error;
    throw new UpstreamFailure(
      502,
      'upstream_unavailable',
      'CloudDeck is not available.',
      true,
      init.method !== undefined && init.method !== 'GET'
    );
  } finally {
    clearTimeout(timeout);
  }
}

const routeErrorSchema = z.object({ error: z.string(), message: z.string() }).strict();
const protocolErrorSchema = z
  .object({
    version: z.literal(1),
    result: z.literal('error'),
    payload: z.object({ code: z.string(), message: z.string(), retryable: z.boolean() }).strict()
  })
  .strict();

export function protocolPayload<T>(
  value: unknown,
  expectedResult: string,
  payloadSchema: ZodType<T>
): T {
  const envelope = z
    .object({ version: z.literal(1), result: z.string(), payload: z.unknown() })
    .strict()
    .safeParse(value);
  if (!envelope.success || envelope.data.result !== expectedResult) {
    throw new UpstreamFailure(
      502,
      'invalid_response',
      'CloudDeck returned an unexpected protocol result.'
    );
  }
  const payload = payloadSchema.safeParse(envelope.data.payload);
  if (!payload.success) {
    throw new UpstreamFailure(
      502,
      'invalid_response',
      'CloudDeck returned data that does not match this dashboard.'
    );
  }
  return payload.data;
}

export function response<T>(value: unknown, schema: ZodType<T>): Response {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new UpstreamFailure(
      502,
      'invalid_response',
      'CloudDeck returned data that does not match this dashboard.'
    );
  }
  return json(parsed.data, { headers: { 'cache-control': 'no-store' } });
}

export function failure(error: unknown): Response {
  if (error instanceof z.ZodError) {
    return json(
      {
        error: 'invalid_request',
        message: 'The dashboard request is not valid.',
        retryable: false,
        outcome_unknown: false
      },
      { status: 400, headers: { 'cache-control': 'no-store' } }
    );
  }
  const detail =
    error instanceof UpstreamFailure
      ? error
      : new UpstreamFailure(500, 'internal', 'The dashboard could not complete the request.');
  return json(
    {
      error: detail.code,
      message: detail.message,
      retryable: detail.retryable,
      outcome_unknown: detail.outcomeUnknown
    },
    { status: detail.status, headers: { 'cache-control': 'no-store' } }
  );
}

export function workBody(action: string, payload: Record<string, unknown>): string {
  return JSON.stringify({ version: 1, action, payload });
}
