import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  BookOpen,
  Check,
  Code2,
  Copy,
  Download,
  KeyRound,
  Play,
  Search,
  ShieldCheck,
  Webhook,
} from 'lucide-react';
import { api } from '../lib/api';
import { getBasePath } from '../lib/basePath';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { OpenAPIOperation, OpenAPIParameter, OpenAPISpec } from '../types';
import { Badge, Button, Card, Input } from '../components/ui/Primitives';
import { SegmentedControl } from '../components/ui/Controls';

type MethodKey = 'get' | 'post' | 'put' | 'patch' | 'delete';
type SnippetLang = 'curl' | 'python' | 'node' | 'go';

interface EndpointEntry {
  id: string;
  tag: string;
  method: MethodKey;
  path: string;
  op: OpenAPIOperation;
}

const METHOD_STYLES: Record<MethodKey, string> = {
  get: 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
  post: 'border-accent/35 bg-accent/12 text-accent',
  put: 'border-indigo-500/30 bg-indigo-500/12 text-indigo-700 dark:text-indigo-300',
  patch: 'border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-300',
  delete: 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300',
};

const RESOURCE_ORDER = [
  'Auth & 2FA',
  'Dashboard & System',
  'Nodes & Relays',
  'Tunnels',
  'Inbounds & Auto-Config',
  'Hosts',
  'Clients & Groups',
  'Outbounds & Routing',
  'Migration',
  'Backups & Telegram',
  'Public Bot API v1',
  'Webhooks',
];

function readCsrfCookie(): string {
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const [k, ...rest] = part.trim().split('=');
    if (k === 'mg_csrf') {
      return decodeURIComponent(rest.join('='));
    }
  }
  return '';
}

function resolveSchema(
  spec: OpenAPISpec | undefined,
  schema: Record<string, unknown> | undefined,
  depth = 0,
): Record<string, unknown> | undefined {
  if (!spec || !schema || depth > 6) return schema;
  const ref = typeof schema.$ref === 'string' ? schema.$ref : '';
  if (ref.startsWith('#/components/schemas/')) {
    const name = ref.replace('#/components/schemas/', '');
    const target = spec.components?.schemas?.[name];
    if (target) {
      return resolveSchema(spec, target, depth + 1);
    }
  }
  return schema;
}

function buildSampleFromSchema(
  spec: OpenAPISpec | undefined,
  rawSchema: Record<string, unknown> | undefined,
  depth = 0,
): unknown {
  if (!rawSchema || depth > 5) return {};
  const schema = resolveSchema(spec, rawSchema, depth) ?? rawSchema;
  if (schema.example !== undefined) return schema.example;
  if (schema.const !== undefined) return schema.const;
  if (schema.default !== undefined) return schema.default;

  const rawType = schema.type;
  const primaryType = Array.isArray(rawType) ? String(rawType[0]) : String(rawType ?? 'object');

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[0];
  }

  switch (primaryType) {
    case 'string':
      if (schema.format === 'date-time') return '2027-01-20T00:00:00Z';
      if (schema.format === 'uri') return 'https://sub.example.com:2096/sub/a1b2c3d4e5f6';
      return 'string';
    case 'integer':
    case 'number':
      return typeof schema.minimum === 'number' ? schema.minimum : 1;
    case 'boolean':
      return true;
    case 'array': {
      const itemSchema = schema.items as Record<string, unknown> | undefined;
      return [buildSampleFromSchema(spec, itemSchema, depth + 1)];
    }
    default: {
      const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
      const out: Record<string, unknown> = {};
      for (const [key, propSchema] of Object.entries(props)) {
        out[key] = buildSampleFromSchema(spec, propSchema, depth + 1);
      }
      return out;
    }
  }
}

interface SchemaPropertyRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

function flattenSchemaRows(
  spec: OpenAPISpec | undefined,
  rawSchema: Record<string, unknown> | undefined,
): SchemaPropertyRow[] {
  const schema = resolveSchema(spec, rawSchema);
  if (!schema) return [];
  const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
  const reqSet = new Set<string>(
    Array.isArray(schema.required) ? (schema.required as string[]) : [],
  );
  return Object.entries(props).map(([name, rawProp]) => {
    const prop = resolveSchema(spec, rawProp) ?? rawProp;
    const rawType = prop.type;
    const typeLabel = Array.isArray(rawType) ? rawType.join(' | ') : String(rawType ?? 'object');
    const descParts: string[] = [];
    if (typeof prop.description === 'string') descParts.push(prop.description);
    if (Array.isArray(prop.enum)) descParts.push(`enum: ${(prop.enum as string[]).join(', ')}`);
    return {
      name,
      type: prop.format ? `${typeLabel} (${String(prop.format)})` : typeLabel,
      required: reqSet.has(name),
      description: descParts.join(' · '),
    };
  });
}

function buildResolvedPath(
  templatePath: string,
  params: OpenAPIParameter[],
  values: Record<string, string>,
): string {
  let finalPath = templatePath;
  const query = new URLSearchParams();
  for (const p of params) {
    const val = (values[p.name] ?? '').trim();
    if (p.in === 'path') {
      const replacement = val || `{${p.name}}`;
      finalPath = finalPath.replace(`{${p.name}}`, encodeURIComponent(replacement));
    } else if (p.in === 'query' && val !== '') {
      query.set(p.name, val);
    }
  }
  const qs = query.toString();
  return qs ? `${finalPath}?${qs}` : finalPath;
}

function isBotApiPath(path: string): boolean {
  return path.startsWith('/api/v1/');
}

function generateCodeSnippet(
  lang: SnippetLang,
  method: MethodKey,
  fullUrl: string,
  apiKey: string,
  bodyText: string,
  hasBody: boolean,
  botApi: boolean,
): string {
  const upper = method.toUpperCase();
  const key = apiKey.trim() || 'mgapi_your_secret_api_key';
  const cleanBody = bodyText.trim();

  if (lang === 'curl') {
    const lines = [`curl -X ${upper} "${fullUrl}" \\`];
    if (botApi) {
      lines.push(`  -H "X-API-Key: ${key}"`);
    } else {
      lines.push('  -b "mg_session=<session_cookie>" \\');
      lines.push('  -H "X-CSRF-Token: <csrf_cookie>"');
    }
    if (hasBody && cleanBody) {
      lines[lines.length - 1] += ' \\';
      lines.push('  -H "Content-Type: application/json" \\');
      lines.push(`  -d '${cleanBody.replace(/'/g, "'\\''")}'`);
    }
    return lines.join('\n');
  }

  if (lang === 'python') {
    const lines = ['import requests', '', `url = "${fullUrl}"`];
    if (botApi) {
      lines.push(`headers = {"X-API-Key": "${key}"}`);
    } else {
      lines.push('headers = {"X-CSRF-Token": "<csrf_cookie>"}');
      lines.push('cookies = {"mg_session": "<session_cookie>"}');
    }
    if (hasBody && cleanBody) {
      lines.push(`payload = ${cleanBody}`);
      lines.push(
        botApi
          ? `resp = requests.request("${upper}", url, headers=headers, json=payload, timeout=15)`
          : `resp = requests.request("${upper}", url, headers=headers, cookies=cookies, json=payload, timeout=15)`,
      );
    } else {
      lines.push(
        botApi
          ? `resp = requests.request("${upper}", url, headers=headers, timeout=15)`
          : `resp = requests.request("${upper}", url, headers=headers, cookies=cookies, timeout=15)`,
      );
    }
    lines.push('print(resp.status_code, resp.json())');
    return lines.join('\n');
  }

  if (lang === 'node') {
    const lines = [
      `const res = await fetch("${fullUrl}", {`,
      `  method: "${upper}",`,
      '  headers: {',
      ...(botApi
        ? [`    "X-API-Key": "${key}",`]
        : ['    "X-CSRF-Token": "<csrf_cookie>",']),
      ...(hasBody && cleanBody ? ['    "Content-Type": "application/json",'] : []),
      '  },',
      ...(!botApi ? ['  credentials: "include",'] : []),
      ...(hasBody && cleanBody ? [`  body: JSON.stringify(${cleanBody}),`] : []),
      '});',
      'const data = await res.json();',
      'console.log(res.status, data);',
    ];
    return lines.join('\n');
  }

  const goLines = [
    'package main',
    '',
    'import (',
    '\t"fmt"',
    '\t"io"',
    '\t"net/http"',
    ...(hasBody && cleanBody ? ['\t"strings"'] : []),
    ')',
    '',
    'func main() {',
  ];
  if (hasBody && cleanBody) {
    goLines.push(`\tbody := strings.NewReader(${JSON.stringify(cleanBody)})`);
    goLines.push(`\treq, _ := http.NewRequest("${upper}", "${fullUrl}", body)`);
    goLines.push('\treq.Header.Set("Content-Type", "application/json")');
  } else {
    goLines.push(`\treq, _ := http.NewRequest("${upper}", "${fullUrl}", nil)`);
  }
  if (botApi) {
    goLines.push(`\treq.Header.Set("X-API-Key", "${key}")`);
  } else {
    goLines.push('\treq.Header.Set("X-CSRF-Token", "<csrf_cookie>")');
    goLines.push('\treq.Header.Set("Cookie", "mg_session=<session_cookie>")');
  }
  goLines.push(
    '\tresp, err := http.DefaultClient.Do(req)',
    '\tif err != nil {',
    '\t\tpanic(err)',
    '\t}',
    '\tdefer resp.Body.Close()',
    '\traw, _ := io.ReadAll(resp.Body)',
    '\tfmt.Println(resp.StatusCode, string(raw))',
    '}',
  );
  return goLines.join('\n');
}

const PYTHON_WEBHOOK_VERIFY = `import hashlib
import hmac
from fastapi import FastAPI, Header, HTTPException, Request

WEBHOOK_SECRET = "whsec_your_signing_secret"
app = FastAPI()

@app.post("/mixgate/webhook")
async def mixgate_webhook(
    request: Request,
    x_mixgate_event: str = Header(...),
    x_mixgate_signature: str = Header(...),
):
    raw_body = await request.body()
    expected = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, x_mixgate_signature):
        raise HTTPException(status_code=401, detail="Invalid signature")
    payload = await request.json()
    return {"received": x_mixgate_event, "timestamp": payload.get("timestamp")}`;

const NODE_WEBHOOK_VERIFY = `import crypto from "node:crypto";
import express from "express";

const WEBHOOK_SECRET = "whsec_your_signing_secret";
const app = express();

app.post("/mixgate/webhook", express.raw({ type: "application/json" }), (req, res) => {
  const signature = String(req.header("X-MixGate-Signature") || "");
  const event = String(req.header("X-MixGate-Event") || "");
  const expected =
    "sha256=" +
    crypto.createHmac("sha256", WEBHOOK_SECRET).update(req.body).digest("hex");

  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).json({ error: "invalid signature" });
  }
  const payload = JSON.parse(req.body.toString("utf8"));
  return res.json({ received: event, timestamp: payload.timestamp });
});`;

export function ApiDocsPage() {
  const { t } = useI18n();
  const [apiKeyMemory, setApiKeyMemory] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [viewMode, setViewMode] = useState<'endpoints' | 'webhooks'>('endpoints');
  const [selectedId, setSelectedId] = useState('');
  const [snippetLang, setSnippetLang] = useState<SnippetLang>('curl');
  const [webhookLang, setWebhookLang] = useState<'python' | 'node'>('python');
  const [copiedId, setCopiedId] = useState('');

  const [paramValues, setParamValues] = useState<Record<string, string>>({});
  const [bodyDraft, setBodyDraft] = useState('');
  const [runnerPending, setRunnerPending] = useState(false);
  const [runnerResult, setRunnerResult] = useState<{
    status: number;
    latencyMs: number;
    body: string;
  } | null>(null);

  const specQuery = useQuery({
    queryKey: ['openapi-spec'],
    queryFn: api.getOpenAPISpec,
  });

  const endpoints = useMemo<EndpointEntry[]>(() => {
    const spec = specQuery.data;
    if (!spec?.paths) return [];
    const list: EndpointEntry[] = [];
    const methods: MethodKey[] = ['get', 'post', 'put', 'patch', 'delete'];
    for (const [pathStr, ops] of Object.entries(spec.paths)) {
      for (const m of methods) {
        const op = ops[m];
        if (!op) continue;
        const tag = op.tags?.[0] || 'General';
        list.push({
          id: `${m}:${pathStr}`,
          tag,
          method: m,
          path: pathStr,
          op,
        });
      }
    }
    return list;
  }, [specQuery.data]);

  const filteredEndpoints = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return endpoints;
    return endpoints.filter(
      (ep) =>
        ep.path.toLowerCase().includes(q) ||
        ep.tag.toLowerCase().includes(q) ||
        ep.method.toLowerCase().includes(q) ||
        (ep.op.summary ?? '').toLowerCase().includes(q),
    );
  }, [endpoints, searchQuery]);

  const groupedEndpoints = useMemo(() => {
    const groups: Record<string, EndpointEntry[]> = {};
    for (const ep of filteredEndpoints) {
      if (!groups[ep.tag]) groups[ep.tag] = [];
      groups[ep.tag].push(ep);
    }
    const orderedTags = [
      ...RESOURCE_ORDER.filter((tag) => groups[tag]?.length),
      ...Object.keys(groups).filter((tag) => !RESOURCE_ORDER.includes(tag)),
    ];
    return orderedTags.map((tag) => ({ tag, items: groups[tag] }));
  }, [filteredEndpoints]);

  useEffect(() => {
    if (!selectedId && endpoints.length > 0) {
      setSelectedId(endpoints[0].id);
    }
  }, [endpoints, selectedId]);

  const currentEndpoint = useMemo(
    () => endpoints.find((e) => e.id === selectedId) ?? endpoints[0] ?? null,
    [endpoints, selectedId],
  );

  useEffect(() => {
    if (!currentEndpoint) return;
    const defaults: Record<string, string> = {};
    for (const p of currentEndpoint.op.parameters ?? []) {
      if (p.in === 'path') {
        defaults[p.name] = p.name === 'id' ? '1' : 'sample';
      }
    }
    setParamValues(defaults);
    const reqSchema =
      currentEndpoint.op.requestBody?.content?.['application/json']?.schema;
    if (reqSchema) {
      const sample = buildSampleFromSchema(specQuery.data, reqSchema);
      setBodyDraft(JSON.stringify(sample, null, 2));
    } else {
      setBodyDraft('');
    }
    setRunnerResult(null);
  }, [currentEndpoint, specQuery.data]);

  const handleCopy = async (id: string, text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(''), 2000);
    }
  };

  const handleDownloadSpec = () => {
    if (!specQuery.data) return;
    const blob = new Blob([JSON.stringify(specQuery.data, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mixgate-openapi-3.1.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRunLive = async () => {
    if (!currentEndpoint) return;
    const params = currentEndpoint.op.parameters ?? [];
    const targetPath = buildResolvedPath(currentEndpoint.path, params, paramValues);
    const method = currentEndpoint.method.toUpperCase();
    const hasBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
    const botApi = isBotApiPath(currentEndpoint.path);
    const fetchUrl = botApi ? targetPath : `${getBasePath()}${targetPath}`;

    const headers = new Headers();
    if (botApi && apiKeyMemory.trim()) {
      headers.set('X-API-Key', apiKeyMemory.trim());
    } else if (!botApi && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const csrf = readCsrfCookie();
      if (csrf) {
        headers.set('X-CSRF-Token', csrf);
      }
    }
    if (hasBody && bodyDraft.trim()) {
      headers.set('Content-Type', 'application/json');
    }

    setRunnerPending(true);
    const started = performance.now();
    try {
      const resp = await fetch(fetchUrl, {
        method,
        headers,
        credentials: botApi ? 'same-origin' : 'include',
        body: hasBody && bodyDraft.trim() ? bodyDraft : undefined,
      });
      const elapsed = Math.round(performance.now() - started);
      const rawText = await resp.text();
      let pretty = rawText;
      try {
        pretty = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch {
      }
      setRunnerResult({ status: resp.status, latencyMs: elapsed, body: pretty });
    } catch (err) {
      const elapsed = Math.round(performance.now() - started);
      setRunnerResult({
        status: 0,
        latencyMs: elapsed,
        body: err instanceof Error ? err.message : 'Network error',
      });
    } finally {
      setRunnerPending(false);
    }
  };

  const spec = specQuery.data;
  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://panel.example.com';

  const reqBodySchema =
    currentEndpoint?.op.requestBody?.content?.['application/json']?.schema;
  const reqBodyRows = useMemo(
    () => flattenSchemaRows(spec, reqBodySchema),
    [spec, reqBodySchema],
  );

  const exampleResponseText = useMemo(() => {
    if (!currentEndpoint || !spec) return '{}';
    const responses = currentEndpoint.op.responses ?? {};
    const okEntry = responses['200'] ?? responses['201'];
    const respSchema = okEntry?.content?.['application/json']?.schema;
    if (!respSchema) return '{}';
    return JSON.stringify(buildSampleFromSchema(spec, respSchema), null, 2);
  }, [currentEndpoint, spec]);

  const resolvedPreviewPath = currentEndpoint
    ? buildResolvedPath(currentEndpoint.path, currentEndpoint.op.parameters ?? [], paramValues)
    : '/api/v1/info';

  const currentIsBotApi = currentEndpoint ? isBotApiPath(currentEndpoint.path) : true;
  const currentHasBody =
    currentEndpoint?.method === 'post' ||
    currentEndpoint?.method === 'put' ||
    currentEndpoint?.method === 'patch';

  const snippetText = currentEndpoint
    ? generateCodeSnippet(
        snippetLang,
        currentEndpoint.method,
        `${origin}${currentIsBotApi ? resolvedPreviewPath : `${getBasePath()}${resolvedPreviewPath}`}`,
        apiKeyMemory,
        bodyDraft,
        currentHasBody,
        currentIsBotApi,
      )
    : '';

  const webhookEventNames = useMemo(() => Object.keys(spec?.webhooks ?? {}), [spec]);

  const webhookSamplePayload = useMemo(() => {
    const whSchema = spec?.components?.schemas?.WebhookPayload;
    if (!whSchema) return '{}';
    return JSON.stringify(buildSampleFromSchema(spec, whSchema), null, 2);
  }, [spec]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.apiDocs.title}</h1>
          <Badge tone="blue">OpenAPI {spec?.openapi ?? '3.1.0'}</Badge>
          <Badge tone="neutral">{endpoints.length} endpoints</Badge>
        </div>
        <Button size="sm" variant="secondary" onClick={handleDownloadSpec} disabled={!spec}>
          <Download className="h-3.5 w-3.5" />
          {t.apiDocs.downloadSpec}
        </Button>
      </div>

      <Card className="p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <SegmentedControl<'endpoints' | 'webhooks'>
            value={viewMode}
            onChange={setViewMode}
            options={[
              {
                value: 'endpoints',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <BookOpen className="h-3.5 w-3.5" />
                    {t.apiDocs.endpointsTab}
                  </span>
                ),
              },
              {
                value: 'webhooks',
                label: (
                  <span className="inline-flex items-center gap-1.5">
                    <Webhook className="h-3.5 w-3.5" />
                    {t.apiDocs.webhooksTab}
                  </span>
                ),
              },
            ]}
          />

          <div className="flex min-w-[260px] flex-1 max-w-md items-center gap-2">
            <div className="relative flex-1">
              <KeyRound className="pointer-events-none absolute start-3 top-2.5 h-4 w-4 text-inkMuted" />
              <Input
                type="password"
                dir="ltr"
                value={apiKeyMemory}
                onChange={(e) => setApiKeyMemory(e.target.value)}
                placeholder={t.apiDocs.apiKeyPlaceholder}
                className="ps-9 font-mono text-xs"
              />
            </div>
            <Badge tone="neutral">{t.apiDocs.memoryOnly}</Badge>
          </div>
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="flex max-h-[78vh] flex-col p-3.5 lg:col-span-4 xl:col-span-3">
          <div className="relative mb-3">
            <Search className="pointer-events-none absolute start-3 top-2.5 h-3.5 w-3.5 text-inkMuted" />
            <Input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter routes..."
              className="ps-8 text-xs"
            />
          </div>

          <div className="flex-1 space-y-4 overflow-y-auto pe-1">
            {groupedEndpoints.map((group) => (
              <div key={group.tag}>
                <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-wider text-inkMuted">
                  {group.tag}
                </div>
                <div className="space-y-1">
                  {group.items.map((ep) => {
                    const active = viewMode === 'endpoints' && currentEndpoint?.id === ep.id;
                    return (
                      <button
                        key={ep.id}
                        type="button"
                        onClick={() => {
                          setViewMode('endpoints');
                          setSelectedId(ep.id);
                        }}
                        className={cn(
                          'flex w-full items-center gap-2 rounded-2xl border px-2.5 py-2 text-start text-xs transition-all',
                          active
                            ? 'border-accent/35 bg-accent/12 text-ink shadow-sm'
                            : 'border-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
                        )}
                      >
                        <span
                          dir="ltr"
                          className={cn(
                            'inline-flex w-12 shrink-0 justify-center rounded-full border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase',
                            METHOD_STYLES[ep.method],
                          )}
                        >
                          {ep.method}
                        </span>
                        <span dir="ltr" className="truncate font-mono text-[11px]">
                          {ep.path.replace('/api/v1', '/v1').replace('/api', '')}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}

            <div>
              <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-wider text-inkMuted">
                Webhooks
              </div>
              <button
                type="button"
                onClick={() => setViewMode('webhooks')}
                className={cn(
                  'flex w-full items-center gap-2 rounded-2xl border px-2.5 py-2 text-start text-xs transition-all',
                  viewMode === 'webhooks'
                    ? 'border-accent/35 bg-accent/12 text-ink shadow-sm'
                    : 'border-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
                )}
              >
                <span
                  dir="ltr"
                  className="inline-flex w-12 shrink-0 justify-center rounded-full border border-indigo-500/30 bg-indigo-500/12 px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase text-indigo-600 dark:text-indigo-300"
                >
                  HMAC
                </span>
                <span className="truncate text-[11px] font-medium">{t.apiDocs.webhooksTab}</span>
              </button>
            </div>
          </div>
        </Card>

        <div className="space-y-4 lg:col-span-8 xl:col-span-9">
          {viewMode === 'endpoints' && currentEndpoint && (
            <>
              <Card className="space-y-4 p-5">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline pb-4">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span
                      dir="ltr"
                      className={cn(
                        'rounded-full border px-3 py-1 font-mono text-xs font-bold uppercase',
                        METHOD_STYLES[currentEndpoint.method],
                      )}
                    >
                      {currentEndpoint.method}
                    </span>
                    <code dir="ltr" className="font-mono text-sm font-semibold text-ink">
                      {currentEndpoint.path}
                    </code>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={currentIsBotApi ? 'indigo' : 'blue'}>
                      {currentIsBotApi ? 'X-API-Key' : 'Session + CSRF'}
                    </Badge>
                    {currentEndpoint.op['x-scope'] && (
                      <Badge tone="emerald">
                        <ShieldCheck className="h-3 w-3" />
                        <span dir="ltr" className="font-mono">
                          {currentEndpoint.op['x-scope']}
                        </span>
                      </Badge>
                    )}
                  </div>
                </div>

                {currentEndpoint.op.summary && (
                  <p className="text-sm text-inkSecondary">{currentEndpoint.op.summary}</p>
                )}

                <div>
                  <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                    {t.apiDocs.parameters}
                  </h3>
                  {(currentEndpoint.op.parameters ?? []).length === 0 ? (
                    <p className="text-xs text-inkMuted">{t.apiDocs.noParams}</p>
                  ) : (
                    <div className="overflow-x-auto rounded-2xl border border-hairline">
                      <table className="w-full text-start text-xs">
                        <thead className="border-b border-hairline bg-subtle text-inkMuted">
                          <tr>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramName}
                            </th>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramIn}
                            </th>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramType}
                            </th>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramRequired}
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-hairline">
                          {(currentEndpoint.op.parameters ?? []).map((p) => (
                            <tr key={`${p.in}-${p.name}`}>
                              <td dir="ltr" className="px-3.5 py-2 font-mono font-medium text-ink">
                                {p.name}
                              </td>
                              <td dir="ltr" className="px-3.5 py-2 font-mono text-inkSecondary">
                                {p.in}
                              </td>
                              <td dir="ltr" className="px-3.5 py-2 font-mono text-inkMuted">
                                {String(p.schema?.type ?? 'string')}
                              </td>
                              <td className="px-3.5 py-2">
                                {p.required ? (
                                  <Badge tone="amber">{t.apiDocs.paramRequired}</Badge>
                                ) : (
                                  <span className="text-inkMuted">-</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {reqBodyRows.length > 0 && (
                  <div>
                    <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                      {t.apiDocs.requestBody}
                    </h3>
                    <div className="overflow-x-auto rounded-2xl border border-hairline">
                      <table className="w-full text-start text-xs">
                        <thead className="border-b border-hairline bg-subtle text-inkMuted">
                          <tr>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramName}
                            </th>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramType}
                            </th>
                            <th className="px-3.5 py-2.5 text-start font-medium">
                              {t.apiDocs.paramRequired}
                            </th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-hairline">
                          {reqBodyRows.map((row) => (
                            <tr key={row.name}>
                              <td dir="ltr" className="px-3.5 py-2 font-mono font-medium text-ink">
                                {row.name}
                              </td>
                              <td dir="ltr" className="px-3.5 py-2 font-mono text-inkMuted">
                                {row.type}
                              </td>
                              <td className="px-3.5 py-2">
                                {row.required ? (
                                  <Badge tone="amber">{t.apiDocs.paramRequired}</Badge>
                                ) : (
                                  <span className="text-inkMuted">{row.description || '-'}</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}

                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                      {t.apiDocs.exampleResponse}
                    </h3>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleCopy('example-resp', exampleResponseText)}
                    >
                      {copiedId === 'example-resp' ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedId === 'example-resp' ? t.copied : t.copy}
                    </Button>
                  </div>
                  <pre
                    dir="ltr"
                    className="max-h-56 overflow-auto rounded-2xl border border-hairline bg-panel p-3.5 font-mono text-[11px] text-accent"
                  >
                    {exampleResponseText}
                  </pre>
                </div>
              </Card>

              <Card className="space-y-4 p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
                    <Play className="h-4 w-4 text-accent" />
                    {t.apiDocs.tryItOut}
                  </h3>
                  <code dir="ltr" className="font-mono text-xs text-inkMuted">
                    {currentEndpoint.method.toUpperCase()} {resolvedPreviewPath}
                  </code>
                </div>

                {(currentEndpoint.op.parameters ?? []).length > 0 && (
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {(currentEndpoint.op.parameters ?? []).map((p) => (
                      <div key={`${p.in}-${p.name}`}>
                        <label
                          dir="ltr"
                          className="mb-1 block font-mono text-[11px] font-medium text-inkSecondary"
                        >
                          {p.name} ({p.in})
                        </label>
                        <Input
                          dir="ltr"
                          value={paramValues[p.name] ?? ''}
                          onChange={(e) =>
                            setParamValues((prev) => ({ ...prev, [p.name]: e.target.value }))
                          }
                          placeholder={p.required ? 'required' : 'optional'}
                          className="font-mono text-xs"
                        />
                      </div>
                    ))}
                  </div>
                )}

                {currentHasBody && (
                  <div>
                    <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                      {t.apiDocs.requestBodyInput}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={7}
                      value={bodyDraft}
                      onChange={(e) => setBodyDraft(e.target.value)}
                      className="w-full rounded-2xl border border-hairline bg-subtle p-3.5 font-mono text-xs text-ink focus:border-accent focus:outline-none"
                    />
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <Button size="sm" onClick={handleRunLive} disabled={runnerPending}>
                    <Play className="h-3.5 w-3.5" />
                    {runnerPending ? t.apiDocs.sending : t.apiDocs.sendRequest}
                  </Button>

                  {runnerResult && (
                    <div className="flex items-center gap-2 text-xs">
                      <span className="text-inkMuted">{t.apiDocs.responseStatus}:</span>
                      <Badge
                        tone={
                          runnerResult.status >= 200 && runnerResult.status < 300
                            ? 'emerald'
                            : runnerResult.status >= 400
                              ? 'rose'
                              : 'amber'
                        }
                      >
                        HTTP {runnerResult.status}
                      </Badge>
                      <span className="text-inkMuted">{t.apiDocs.latency}:</span>
                      <Badge tone="neutral">{runnerResult.latencyMs} ms</Badge>
                    </div>
                  )}
                </div>

                {runnerResult && (
                  <pre
                    dir="ltr"
                    className="max-h-72 overflow-auto rounded-2xl border border-hairline bg-panel p-3.5 font-mono text-[11px] text-ink"
                  >
                    {runnerResult.body}
                  </pre>
                )}
              </Card>

              <Card className="space-y-3 p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-ink">
                    <Code2 className="h-4 w-4 text-accent" />
                    {t.apiDocs.codeExamples}
                  </h3>
                  <div className="flex flex-wrap items-center gap-2">
                    <SegmentedControl<SnippetLang>
                      value={snippetLang}
                      onChange={setSnippetLang}
                      options={[
                        { value: 'curl', label: 'cURL' },
                        { value: 'python', label: 'Python' },
                        { value: 'node', label: 'Node.js' },
                        { value: 'go', label: 'Go' },
                      ]}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleCopy('code-snippet', snippetText)}
                    >
                      {copiedId === 'code-snippet' ? (
                        <Check className="h-3.5 w-3.5 text-emerald-500" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedId === 'code-snippet' ? t.copied : t.copy}
                    </Button>
                  </div>
                </div>
                <pre
                  dir="ltr"
                  className="overflow-x-auto rounded-2xl border border-hairline bg-panel p-4 font-mono text-xs text-ink"
                >
                  {snippetText}
                </pre>
              </Card>
            </>
          )}

          {viewMode === 'webhooks' && (
            <div className="space-y-4">
              <Card className="space-y-3.5 p-5">
                <div className="flex items-center gap-2">
                  <Webhook className="h-4 w-4 text-accent" />
                  <h2 className="text-sm font-semibold text-ink">{t.apiDocs.webhookGuideTitle}</h2>
                </div>
                <p className="text-xs text-inkSecondary">{t.apiDocs.webhookGuideDesc}</p>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <SegmentedControl<'python' | 'node'>
                    value={webhookLang}
                    onChange={setWebhookLang}
                    options={[
                      { value: 'python', label: 'Python (FastAPI)' },
                      { value: 'node', label: 'Node.js (Express)' },
                    ]}
                  />
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      handleCopy(
                        'wh-snippet',
                        webhookLang === 'python' ? PYTHON_WEBHOOK_VERIFY : NODE_WEBHOOK_VERIFY,
                      )
                    }
                  >
                    {copiedId === 'wh-snippet' ? (
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedId === 'wh-snippet' ? t.copied : t.copy}
                  </Button>
                </div>

                <pre
                  dir="ltr"
                  className="overflow-x-auto rounded-2xl border border-hairline bg-panel p-4 font-mono text-xs text-ink"
                >
                  {webhookLang === 'python' ? PYTHON_WEBHOOK_VERIFY : NODE_WEBHOOK_VERIFY}
                </pre>
              </Card>

              <Card className="space-y-3 p-5">
                <h3 className="text-sm font-semibold text-ink">{t.apiDocs.webhookEventsTitle}</h3>
                <div className="flex flex-wrap gap-1.5">
                  {webhookEventNames.map((ev) => (
                    <Badge key={ev} tone="blue">
                      <span dir="ltr" className="font-mono">
                        {ev}
                      </span>
                    </Badge>
                  ))}
                </div>
                <pre
                  dir="ltr"
                  className="overflow-x-auto rounded-2xl border border-hairline bg-panel p-4 font-mono text-xs text-accent"
                >
                  {webhookSamplePayload}
                </pre>
              </Card>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
