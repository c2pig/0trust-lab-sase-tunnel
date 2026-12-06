import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { onRequest as edgeMiddleware } from '../functions/api/_middleware';
import {
  buildOtlpLogPayload,
  buildOtlpTracePayload,
  redactSensitiveStrings,
  sanitizeErrorMessage
} from '../functions/api/_telemetry';

const FAKE_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.SuperSecretSignatureXYZ123';
const FAKE_BEARER = 'Bearer super-secret-bearer-token-999';
const FAKE_BASIC = 'Basic dXNlcjpzdXBlcnNlY3JldA==';
const FAKE_PEM =
  '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----';
const FAKE_CLIENT_SECRET = 'cs_live_very_secret_value_42';

describe('_telemetry & _middleware sanitization', () => {
  it('redacts JWTs, Bearer/Basic credentials, PEM blocks, and client_secret/token/api_key/password patterns', () => {
    const raw = [
      `jwt=${FAKE_JWT}`,
      `auth=${FAKE_BEARER}`,
      `basic=${FAKE_BASIC}`,
      `pem=${FAKE_PEM}`,
      `client_secret=${FAKE_CLIENT_SECRET}`,
      `api_key=ak_live_12345`,
      `password=hunter2`,
      `{"token":"tok_json_987","secret":"sec_json_654"}`
    ].join(' ');

    const result = redactSensitiveStrings(raw);
    assert.equal(result.changed, true);
    assert.ok(!result.redacted.includes('SuperSecretSignatureXYZ123'));
    assert.ok(!result.redacted.includes('super-secret-bearer-token-999'));
    assert.ok(!result.redacted.includes('dXNlcjpzdXBlcnNlY3JldA=='));
    assert.ok(!result.redacted.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!result.redacted.includes(FAKE_CLIENT_SECRET));
    assert.ok(!result.redacted.includes('ak_live_12345'));
    assert.ok(!result.redacted.includes('hunter2'));
    assert.ok(!result.redacted.includes('tok_json_987'));
    assert.ok(!result.redacted.includes('sec_json_654'));
    assert.ok(result.redacted.includes('***REDACTED***'));
    assert.ok(result.redacted.includes('***REDACTED_PEM***'));

    const sanitizedErr = sanitizeErrorMessage(new Error(`Upstream failed: ${FAKE_BEARER} client_secret=${FAKE_CLIENT_SECRET}`));
    assert.ok(!sanitizedErr.includes('super-secret-bearer-token-999'));
    assert.ok(!sanitizedErr.includes(FAKE_CLIENT_SECRET));
  });

  it('scrubs sensitive errorMessage in buildOtlpTracePayload and buildOtlpLogPayload (including buildBody)', () => {
    const dirtyError = `Failed with ${FAKE_BEARER} jwt=${FAKE_JWT} ${FAKE_PEM} client_secret=${FAKE_CLIENT_SECRET}`;

    const tracePayload = buildOtlpTracePayload({
      serviceName: 'test-service',
      scopeName: 'test-scope',
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: '00f067aa0ba902b7',
      method: 'POST',
      path: '/api/test',
      status: 500,
      latencyMs: 12,
      sessionId: 'sess-1',
      redactionApplied: false,
      startUnixNano: '1000000000',
      endUnixNano: '1012000000',
      errorMessage: dirtyError
    });

    const traceJson = JSON.stringify(tracePayload);
    assert.ok(!traceJson.includes('super-secret-bearer-token-999'));
    assert.ok(!traceJson.includes('SuperSecretSignatureXYZ123'));
    assert.ok(!traceJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!traceJson.includes(FAKE_CLIENT_SECRET));

    const logPayload = buildOtlpLogPayload({
      serviceName: 'test-service',
      scopeName: 'test-scope',
      traceId: '4bf92f3577b34da6a3ce929d0e0e4736',
      spanId: '00f067aa0ba902b7',
      method: 'POST',
      path: '/api/test',
      status: 500,
      latencyMs: 12,
      sessionId: 'sess-1',
      redactionApplied: false,
      endUnixNano: '1012000000',
      errorMessage: dirtyError
    });

    const logJson = JSON.stringify(logPayload);
    assert.ok(!logJson.includes('super-secret-bearer-token-999'));
    assert.ok(!logJson.includes('SuperSecretSignatureXYZ123'));
    assert.ok(!logJson.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
    assert.ok(!logJson.includes(FAKE_CLIENT_SECRET));

    const bodyAttr = logPayload.resourceLogs[0].scopeLogs[0].logRecords[0].body as {
      stringValue: string;
    };
    const parsedBody = JSON.parse(bodyAttr.stringValue) as {
      redaction_applied: boolean;
      error: string;
    };
    assert.equal(parsedBody.redaction_applied, true);
    assert.ok(!parsedBody.error.includes(FAKE_CLIENT_SECRET));
  });

  it('sanitizes console.error, OTLP exports, and omits secrets from HTTP 500 response in _middleware', async () => {
    const capturedOtlpBodies: string[] = [];
    const capturedConsoleErrors: string[] = [];
    const originalFetch = globalThis.fetch;
    const originalConsoleError = console.error;

    globalThis.fetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      capturedOtlpBodies.push(String(init?.body || ''));
      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    console.error = (...args: unknown[]) => {
      capturedConsoleErrors.push(args.map((a) => String(a)).join(' '));
    };

    try {
      const pending: Promise<unknown>[] = [];
      const res = await edgeMiddleware({
        request: new Request('https://lab.0trust.dev/api/boom', {
          method: 'POST',
          headers: {
            Authorization: FAKE_BEARER
          }
        }),
        env: {
          ENVIRONMENT: 'production',
          OTLP_ENDPOINT: 'https://otlp.example.com'
        },
        waitUntil: (p) => {
          pending.push(p);
        },
        next: async () => {
          throw new Error(
            `Downstream crash: ${FAKE_BEARER} jwt=${FAKE_JWT} ${FAKE_PEM} client_secret=${FAKE_CLIENT_SECRET}`
          );
        }
      });

      assert.equal(res.status, 500);
      const responseText = await res.text();
      const responseJson = JSON.parse(responseText) as { error: string; trace_id: string };
      assert.equal(responseJson.error, 'INTERNAL_EDGE_ERROR');
      assert.ok(typeof responseJson.trace_id === 'string' && responseJson.trace_id.length === 32);
      assert.ok(!responseText.includes('Downstream crash'));
      assert.ok(!responseText.includes('super-secret-bearer-token-999'));
      assert.ok(!responseText.includes('SuperSecretSignatureXYZ123'));
      assert.ok(!responseText.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
      assert.ok(!responseText.includes(FAKE_CLIENT_SECRET));

      assert.equal(capturedConsoleErrors.length, 1);
      const logged = capturedConsoleErrors[0];
      assert.ok(!logged.includes('super-secret-bearer-token-999'));
      assert.ok(!logged.includes('SuperSecretSignatureXYZ123'));
      assert.ok(!logged.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
      assert.ok(!logged.includes(FAKE_CLIENT_SECRET));

      await Promise.all(pending);
      assert.equal(capturedOtlpBodies.length, 2);
      for (const otlpBody of capturedOtlpBodies) {
        assert.ok(!otlpBody.includes('super-secret-bearer-token-999'));
        assert.ok(!otlpBody.includes('SuperSecretSignatureXYZ123'));
        assert.ok(!otlpBody.includes('MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7'));
        assert.ok(!otlpBody.includes(FAKE_CLIENT_SECRET));
      }
    } finally {
      globalThis.fetch = originalFetch;
      console.error = originalConsoleError;
    }
  });
});
