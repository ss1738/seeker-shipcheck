#!/usr/bin/env node
import fs from 'node:fs';
import { scanProject, formatMarkdown, TOOL_NAME, TOOL_VERSION } from '../src/scan.mjs';

const USAGE = `${TOOL_NAME} v${TOOL_VERSION}

Seeker-specific pre-submission checks that complement the official
\`solana-mobile release check\`: MWA association wiring, public-env RPC
credential leaks, client-side SGT entitlement anti-patterns, SIWS payload
completeness, manifest hardening, APK structure, and store icon size.

Usage:
  seeker-shipcheck [projectDir] [options]

Options:
  --apk <path>   Also inspect a built APK (zip structure; binary manifest
                 via aapt/aapt2 when available on PATH)
  --json         Emit the JSON report instead of Markdown
  --out <path>   Write the report to a file instead of stdout
  --strict       Treat warnings as failures (exit 1)
  --help         Show this help

Exit codes: 0 = no errors (and no warnings with --strict), 1 = errors found,
2 = the scan itself failed (bad directory, unreadable APK path, ...).
`;

function parseArgs(argv) {
  const out = { root: '.', apk: null, json: false, out: null, strict: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--json') out.json = true;
    else if (a === '--strict') out.strict = true;
    else if (a === '--apk') out.apk = argv[++i] ?? null;
    else if (a === '--out') out.out = argv[++i] ?? null;
    else if (a.startsWith('--apk=')) out.apk = a.slice('--apk='.length);
    else if (a.startsWith('--out=')) out.out = a.slice('--out='.length);
    else if (a.startsWith('--')) throw new Error(`Unknown option: ${a}`);
    else out.root = a;
  }
  return out;
}

let args;
try {
  args = parseArgs(process.argv.slice(2));
} catch (e) {
  console.error(`${TOOL_NAME}: ${e.message}\n\n${USAGE}`);
  process.exit(2);
}
if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

let report;
try {
  report = scanProject(args.root, { apk: args.apk });
} catch (e) {
  console.error(`${TOOL_NAME}: ${e.message}`);
  process.exit(2);
}

const rendered = args.json ? JSON.stringify(report, null, 2) + '\n' : formatMarkdown(report);
if (args.out) {
  fs.writeFileSync(args.out, rendered);
  console.error(`${TOOL_NAME}: wrote ${args.out} (${report.summary.errors} error(s), ${report.summary.warnings} warning(s))`);
} else {
  process.stdout.write(rendered);
}

const failed = report.summary.errors > 0 || (args.strict && report.summary.warnings > 0);
process.exit(failed ? 1 : 0);
