#!/usr/bin/env node
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import type { Readable, Writable } from 'node:stream';
import { auditYaml, simulateYaml, YamlParseError } from './engine/index.ts';

const SERVER_INFO = { name: 'netpolsim', version: '1.0.0' };

const TOOLS = [
  {
    name: 'audit_k8s_netpol',
    description: 'Audit Kubernetes YAML manifests (NetworkPolicy, Pod, Deployment, StatefulSet, Namespace) for NetworkPolicy isolation risks. Returns 14 rule findings NP001-NP014, reachability matrix, hardened default-deny + DNS + allowlist YAML, Markdown PR comment, SARIF 2.1.0, and GitHub annotations.',
    inputSchema: {
      type: 'object',
      properties: {
        yaml: { type: 'string', description: 'Multi-document Kubernetes YAML manifest content.' },
        manifests: { type: 'string', description: 'Alias for yaml.' },
        format: { type: 'string', enum: ['json', 'markdown', 'sarif', 'annotations'], description: 'Output format. Defaults to json.' },
        artifact: { type: 'string', description: 'Artifact filename used in SARIF and annotations. Defaults to k8s.yaml.' },
      },
      anyOf: [{ required: ['yaml'] }, { required: ['manifests'] }],
    },
  },
  {
    name: 'simulate_pod_reachability',
    description: 'Simulate Kubernetes NetworkPolicy pod-to-pod reachability deterministically. Returns the full ordered reachability matrix and findings. If source and destination are supplied, also returns the exact allow/deny decision with ingress and egress reasons for that pod pair and optional port/protocol.',
    inputSchema: {
      type: 'object',
      properties: {
        yaml: { type: 'string', description: 'Multi-document Kubernetes YAML manifest content.' },
        manifests: { type: 'string', description: 'Alias for yaml.' },
        source: { type: 'string', description: 'Source pod reference: "namespace/name" or unique pod name.' },
        destination: { type: 'string', description: 'Destination pod reference: "namespace/name" or unique pod name.' },
        port: { type: 'number', description: 'Destination port to test.' },
        protocol: { type: 'string', enum: ['TCP', 'UDP', 'SCTP'], description: 'Destination protocol (default TCP when port is supplied).' },
      },
      anyOf: [{ required: ['yaml'] }, { required: ['manifests'] }],
    },
  },
];

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface ToolCallResult {
  content: { type: 'text'; text: string }[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}

function textResult(text: string, structured?: Record<string, unknown>): ToolCallResult {
  const result: ToolCallResult = { content: [{ type: 'text', text }] };
  if (structured) result.structuredContent = structured;
  return result;
}

function errorResult(message: string): ToolCallResult {
  return { isError: true, content: [{ type: 'text', text: message }] };
}

function yamlFromArgs(args: Record<string, unknown>): string | null {
  const value = args.yaml ?? args.manifests ?? args.content;
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function callTool(name: string, args: Record<string, unknown>): ToolCallResult {
  const yaml = yamlFromArgs(args);
  if (name === 'audit_k8s_netpol') {
    if (!yaml) return errorResult('Missing required argument: yaml (or manifests). Provide Kubernetes YAML text.');
    const format = typeof args.format === 'string' ? args.format.toLowerCase() : 'json';
    const artifact = typeof args.artifact === 'string' ? args.artifact : 'k8s.yaml';
    try {
      const result = auditYaml(yaml, { artifact });
      if (format === 'markdown' || format === 'md') return textResult(result.markdown);
      if (format === 'annotations' || format === 'github') return textResult(result.annotations.join('\n'));
      if (format === 'sarif') return textResult(JSON.stringify(result.sarif, null, 2), result.sarif);
      return textResult(JSON.stringify(result, null, 2), result as unknown as Record<string, unknown>);
    } catch (err) {
      if (err instanceof YamlParseError) return errorResult(err.message);
      return errorResult(`Audit failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (name === 'simulate_pod_reachability') {
    if (!yaml) return errorResult('Missing required argument: yaml (or manifests). Provide Kubernetes YAML text.');
    const source = typeof args.source === 'string' ? args.source : undefined;
    const destination = typeof args.destination === 'string' ? args.destination : undefined;
    if ((source && !destination) || (!source && destination)) {
      return errorResult('Provide both source and destination to evaluate a specific pod pair, or omit both to return the full reachability matrix.');
    }
    const port = args.port !== undefined && args.port !== null ? Number(args.port) : undefined;
    if (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535)) {
      return errorResult('port must be an integer between 1 and 65535.');
    }
    const protocol = typeof args.protocol === 'string' ? args.protocol.toUpperCase() : undefined;
    if (protocol && !['TCP', 'UDP', 'SCTP'].includes(protocol)) {
      return errorResult('protocol must be TCP, UDP, or SCTP.');
    }
    try {
      const result = simulateYaml(yaml, { source, destination, port, protocol });
      return textResult(JSON.stringify(result, null, 2), result as unknown as Record<string, unknown>);
    } catch (err) {
      if (err instanceof YamlParseError) return errorResult(err.message);
      return errorResult(`Simulation failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return errorResult(`Unknown tool: ${name}`);
}

function handleRequest(message: JsonRpcRequest): Record<string, unknown> | null {
  const method = message.method;
  const id = message.id;
  // Notifications have no id and must not receive a response.
  if (typeof method !== 'string') {
    if (id === undefined) return null;
    return { jsonrpc: '2.0', id: id ?? null, error: { code: -32600, message: 'Invalid Request' } };
  }
  if (id === undefined && method.startsWith('notifications/')) return null;
  const params = (message.params && typeof message.params === 'object' && !Array.isArray(message.params)) ? message.params : {};

  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-03-26';
    return {
      jsonrpc: '2.0',
      id: id ?? null,
      result: {
        protocolVersion: requested,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions: 'Use audit_k8s_netpol to audit Kubernetes NetworkPolicy manifests and simulate_pod_reachability to inspect pod-to-pod traffic before apply.',
      },
    };
  }
  if (method === 'ping') {
    if (id === undefined) return null;
    return { jsonrpc: '2.0', id: id ?? null, result: {} };
  }
  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id: id ?? null, result: { tools: TOOLS } };
  }
  if (method === 'tools/call') {
    const name = typeof params.name === 'string' ? params.name : '';
    if (name !== 'audit_k8s_netpol' && name !== 'simulate_pod_reachability') {
      return { jsonrpc: '2.0', id: id ?? null, error: { code: -32602, message: `Unknown tool: ${name}` } };
    }
    const args = (params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments))
      ? params.arguments as Record<string, unknown>
      : {};
    const result = callTool(name, args);
    return { jsonrpc: '2.0', id: id ?? null, result };
  }
  if (method === 'resources/list') {
    return { jsonrpc: '2.0', id: id ?? null, result: { resources: [] } };
  }
  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id: id ?? null, result: { prompts: [] } };
  }
  if (method === 'logging/setLevel') {
    if (id === undefined) return null;
    return { jsonrpc: '2.0', id: id ?? null, result: {} };
  }
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') return null;
  if (id === undefined) return null;
  return { jsonrpc: '2.0', id: id ?? null, error: { code: -32601, message: `Method not found: ${method}` } };
}

export interface McpServerOptions {
  input?: Readable;
  output?: Writable;
}

export async function runMcpServer(options: McpServerOptions = {}): Promise<void> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const rl = createInterface({ input, crlfDelay: Infinity });
  const write = (payload: Record<string, unknown>) => {
    output.write(JSON.stringify(payload) + '\n');
  };
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      write({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
      return;
    }
    try {
      const response = handleRequest(parsed as JsonRpcRequest);
      if (response) write(response);
    } catch (err) {
      write({
        jsonrpc: '2.0',
        id: (parsed as JsonRpcRequest).id ?? null,
        error: { code: -32603, message: `Internal error: ${err instanceof Error ? err.message : String(err)}` },
      });
    }
  });
  const { promise, resolve } = Promise.withResolvers<void>();
  rl.on('close', () => resolve());
  input.on('end', () => resolve());
  await promise;
}

export let mcpAutoStarted: Promise<void> | null = null;
const entry = process.argv[1];
if (entry && import.meta.url === pathToFileURL(entry).href) {
  mcpAutoStarted = runMcpServer();
}
