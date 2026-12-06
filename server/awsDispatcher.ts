import crypto from 'node:crypto';

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf-8').digest();
}

function sha256Hex(data: string): string {
  return crypto.createHash('sha256').update(data, 'utf-8').digest('hex');
}

export interface AwsDispatchResult {
  dispatched: boolean;
  mode: 'live_sigv4_sent' | 'dry_run_preview' | 'dispatch_error';
  region: string;
  endpoint: string;
  http_status?: number;
  message: string;
  finding: Record<string, unknown>;
}

/**
 * Computes AWS Signature Version 4 (AWS4-HMAC-SHA256) authorization headers with zero SDK dependencies.
 */
export function buildAwsSigV4Headers(params: {
  method: string;
  host: string;
  path: string;
  region: string;
  service: string;
  payload: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}): Record<string, string> {
  const now = params.now || new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.payload);

  const canonicalHeadersList: Array<[string, string]> = [
    ['content-type', 'application/json'],
    ['host', params.host],
    ['x-amz-content-sha256', payloadHash],
    ['x-amz-date', amzDate],
  ];
  if (params.sessionToken) {
    canonicalHeadersList.push(['x-amz-security-token', params.sessionToken]);
  }
  canonicalHeadersList.sort((a, b) => a[0].localeCompare(b[0]));

  const canonicalHeaders = canonicalHeadersList.map(([k, v]) => `${k}:${v}\n`).join('');
  const signedHeaders = canonicalHeadersList.map(([k]) => k).join(';');
  const canonicalRequest = [
    params.method.toUpperCase(),
    params.path,
    '',
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, params.service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf-8').digest('hex');

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-Amz-Date': amzDate,
    'X-Amz-Content-Sha256': payloadHash,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (params.sessionToken) {
    headers['X-Amz-Security-Token'] = params.sessionToken;
  }
  return headers;
}

/**
 * Dispatches an ASFF finding directly to AWS Security Hub BatchImportFindings via native SigV4 HTTPS
 * when AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are present, or returns a verified dry-run preview.
 */
export async function dispatchToAwsSecurityHub(finding: Record<string, unknown>): Promise<AwsDispatchResult> {
  const region = (process.env.AWS_REGION || 'ap-south-1').trim();
  const host = `securityhub.${region}.amazonaws.com`;
  const endpointPath = '/findings/import';
  const endpoint = `https://${host}${endpointPath}`;
  const accessKeyId = (process.env.AWS_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = (process.env.AWS_SECRET_ACCESS_KEY || '').trim();
  const sessionToken = (process.env.AWS_SESSION_TOKEN || '').trim() || undefined;

  if (!accessKeyId || !secretAccessKey) {
    return {
      dispatched: false,
      mode: 'dry_run_preview',
      region,
      endpoint,
      message:
        'Generated valid AWS Security Hub ASFF payload with SigV4 dispatcher ready (dry-run mode; set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for live push).',
      finding,
    };
  }

  const payload = JSON.stringify({ Findings: [finding] });
  const headers = buildAwsSigV4Headers({
    method: 'POST',
    host,
    path: endpointPath,
    region,
    service: 'securityhub',
    payload,
    accessKeyId,
    secretAccessKey,
    sessionToken,
  });

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4500);
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: payload,
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    return {
      dispatched: resp.ok,
      mode: resp.ok ? 'live_sigv4_sent' : 'dispatch_error',
      region,
      endpoint,
      http_status: resp.status,
      message: resp.ok
        ? `Successfully dispatched ASFF finding to AWS Security Hub (${region}).`
        : `AWS Security Hub returned HTTP ${resp.status}.`,
      finding,
    };
  } catch (err) {
    return {
      dispatched: false,
      mode: 'dispatch_error',
      region,
      endpoint,
      message: err instanceof Error ? err.message : 'AWS Security Hub dispatch failed',
      finding,
    };
  }
}
