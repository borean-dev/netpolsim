#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { auditYaml, DEMO_YAML, YamlParseError, SEVERITY_RANK } from './engine/index.ts';
import { runMcpServer, mcpAutoStarted } from './mcp.ts';
import { toTextReport } from './engine/report.ts';
import type { Severity } from './engine/types.ts';

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      while (++i < argv.length) positional.push(argv[i]);
      break;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq >= 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

const HELP = `NetPolSim - Kubernetes NetworkPolicy simulator and zero-trust isolation auditor

Usage:
  netpolsim check <file|-> [options]      Audit Kubernetes YAML manifests
  netpolsim demo                          Print the multi-namespace demo manifest
  netpolsim mcp                           Run the zero-dependency MCP stdio server
  netpolsim --version                     Print version
  netpolsim --help                        Show this help

Check options:
  --format <format>       text | json | markdown | sarif | annotations | hardened
  --fail-on <severity>    critical | high | medium | low | never (default: high)
  --output <path>         Write the formatted output to a file
  --sarif-file <path>     Always write SARIF 2.1.0 to this path as well
  --artifact <name>       File name used in SARIF/annotations (default: input file)
  --fail-on high          Exit 1 when at least one finding meets the threshold
  --                      Treat all remaining arguments as manifest paths

Examples:
  netpolsim check k8s.yaml --format markdown --fail-on high
  netpolsim check k8s.yaml --format sarif --output netpolsim.sarif
  netpolsim check k8s.yaml --format annotations --sarif-file netpolsim.sarif --fail-on critical
`;

function formatValue(format: string): string {
  return format.trim().toLowerCase();
}

const args = parseArgs(process.argv.slice(2));

if (args.flags.version) {
  console.log('netpolsim 1.0.0');
  process.exit(0);
}

if (args.flags.help || args.positional.length === 0) {
  console.log(HELP);
  process.exit(0);
}

const command = args.positional[0];

if (command === 'demo') {
  process.stdout.write(DEMO_YAML);
  process.exit(0);
}

if (command === 'mcp') {
  await (mcpAutoStarted ?? runMcpServer());
  process.exit(0);
}

if (command !== 'check' && command !== 'audit') {
  console.error(`NetPolSim: unknown command "${command}"\n`);
  console.error(HELP);
  process.exit(2);
}

const files = args.positional.slice(1);
if (files.length === 0) {
  console.error('NetPolSim: check requires at least one YAML file (or "-" for stdin)');
  process.exit(2);
}

const format = args.flags.format === true ? 'text' : formatValue(String(args.flags.format ?? 'text'));
if (!['text', 'json', 'markdown', 'md', 'sarif', 'annotations', 'github', 'hardened', 'yaml'].includes(format)) {
  console.error(`NetPolSim: unsupported format "${format}"`);
  process.exit(2);
}

const failOnRaw = args.flags['fail-on'] === true ? 'high' : String(args.flags['fail-on'] ?? 'high').toLowerCase();
if (failOnRaw !== 'never' && !Object.hasOwn(SEVERITY_RANK, failOnRaw)) {
  console.error(`NetPolSim: invalid --fail-on value "${failOnRaw}" (use critical, high, medium, low, or never)`);
  process.exit(2);
}

let yaml = '';
const artifact = args.flags.artifact === true
  ? 'k8s.yaml'
  : (typeof args.flags.artifact === 'string'
    ? args.flags.artifact
    : (files.length === 1 && files[0] !== '-' ? basename(files[0]) : 'manifests.yaml'));

try {
  const parts: string[] = [];
  for (const file of files) {
    if (file === '-') {
      parts.push(readFileSync(0, 'utf8'));
    } else {
      parts.push(readFileSync(file, 'utf8'));
    }
  }
  yaml = parts.join('\n---\n');
} catch (err) {
  console.error(`NetPolSim: cannot read input: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
}

let result;
try {
  result = auditYaml(yaml, { artifact });
} catch (err) {
  if (err instanceof YamlParseError) {
    console.error(`NetPolSim: ${err.message}`);
    process.exit(2);
  }
  console.error(`NetPolSim: audit failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
}

if (typeof args.flags['sarif-file'] === 'string') {
  try {
    writeFileSync(args.flags['sarif-file'], JSON.stringify(result.sarif, null, 2) + '\n', 'utf8');
  } catch (err) {
    console.error(`NetPolSim: cannot write SARIF file: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

let output: string;
switch (format) {
  case 'json':
    output = JSON.stringify(result, null, 2) + '\n';
    break;
  case 'markdown':
  case 'md':
    output = result.markdown.endsWith('\n') ? result.markdown : result.markdown + '\n';
    break;
  case 'sarif':
    output = JSON.stringify(result.sarif, null, 2) + '\n';
    break;
  case 'annotations':
  case 'github':
    output = result.annotations.join('\n') + (result.annotations.length > 0 ? '\n' : '');
    break;
  case 'hardened':
  case 'yaml':
    output = result.hardenedYaml;
    break;
  default:
    output = toTextReport(result) + '\n';
}

if (typeof args.flags.output === 'string') {
  try {
    writeFileSync(args.flags.output, output, 'utf8');
  } catch (err) {
    console.error(`NetPolSim: cannot write output: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
  console.log(`NetPolSim: wrote ${format} report to ${args.flags.output} (${result.summary.total} findings: ${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.low} low)`);
} else {
  process.stdout.write(output);
}

if (failOnRaw !== 'never') {
  const threshold = SEVERITY_RANK[failOnRaw as Severity];
  const failed = result.findings.some((f) => SEVERITY_RANK[f.severity] <= threshold);
  if (failed) process.exit(1);
}
process.exit(0);
