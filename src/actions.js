// What the GitHub runner offers: inputs, outputs, state, log commands.
import { appendFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';

export const input = (name, env = process.env) =>
  (env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? '').trim();

// A command ends at the end of its line. Escaped, text from the code or the server cannot start another one.
export const escapeData = (s) =>
  String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
export const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

export function command(name, message, properties = {}) {
  const props = Object.entries(properties)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(([k, v]) => `${k}=${escapeProperty(v)}`)
    .join(',');
  process.stdout.write(`::${name}${props ? ` ${props}` : ''}::${escapeData(message)}\n`);
}

// Plain log lines are read for commands too: "::name" at the start, and the old "##[name]" anywhere.
export const log = (message) =>
  process.stdout.write(
    `${String(message).replace(/[\r\n]+/g, ' ').replace(/^\s*::/, '  : :').replace(/##\[/g, '## [')}\n`,
  );
export const warn = (message) => command('warning', message);
export const fail = (message) => command('error', message);
export const mask = (secret) => secret && command('add-mask', secret);

function toFile(variable, name, value) {
  const file = process.env[variable];
  if (!file) return;
  const end = `end_${randomUUID()}`;
  appendFileSync(file, `${name}<<${end}\n${value}\n${end}\n`);
}
export const output = (name, value) => toFile('GITHUB_OUTPUT', name, String(value ?? ''));
export const saveState = (name, value) => toFile('GITHUB_STATE', name, String(value ?? ''));
export const state = (name) => process.env[`STATE_${name}`] ?? '';

export function summary(markdown) {
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`);
}
