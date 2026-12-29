// The code of the checked-out commit as a ZIP.
//
// Read from git's own objects, not from the folder: what an earlier step built or changed on disk is not part
// of the change, and "export-ignore" in .gitattributes (which `git archive` follows) would let a pull request
// hide files from its own check. Everything in the commit goes along, also .env files and keys: finding
// those is part of the check.
import { spawn, execFile } from 'node:child_process';
import { open } from 'node:fs/promises';
import { promisify } from 'node:util';
import { crc32, deflateRawSync } from 'node:zlib';
import { NotChecked } from './outcomes.js';

const run = promisify(execFile);
export const LIMITS = { file: 50 * 1024 * 1024, total: 600 * 1024 * 1024, archive: 200 * 1024 * 1024, entries: 19_000 };

export async function git(cwd, ...args) {
  // The folder is the runner's own checkout, also when a container runs as another user.
  const { stdout } = await run('git', ['-c', `safe.directory=${cwd.replace(/\\/g, '/')}`, ...args], {
    cwd,
    encoding: 'buffer',
    maxBuffer: 256 * 1024 * 1024,
  });
  return stdout;
}

export async function headOf(cwd) {
  try {
    return (await git(cwd, 'rev-parse', '--verify', 'HEAD^{commit}')).toString().trim();
  } catch {
    return '';
  }
}

/** [{path, oid, size}] of the commit's files, and what is not a file (links, submodules). */
export async function filesOf(cwd, commit) {
  const text = (await git(cwd, 'ls-tree', '-r', '-z', '-l', '--full-tree', commit)).toString('utf8');
  const files = [];
  const notFiles = [];
  for (const row of text.split('\0')) {
    if (!row) continue;
    const tab = row.indexOf('\t');
    const [mode, type, oid, size] = row.slice(0, tab).split(/\s+/);
    const path = row.slice(tab + 1);
    if (type !== 'blob' || mode === '120000') notFiles.push(path);
    else files.push({ path, oid, size: Number(size) });
  }
  return { files, notFiles };
}

/** The contents of many blobs, one at a time, from one git process. */
async function* contents(cwd, files) {
  const git = spawn('git', ['-c', `safe.directory=${cwd.replace(/\\/g, '/')}`, 'cat-file', '--batch'], {
    cwd,
    stdio: ['pipe', 'pipe', 'inherit'],
  });
  const ended = new Promise((resolve) => git.on('close', resolve));
  git.stdin.on('error', () => {}); // git ended early; the missing answer below says so
  const chunks = git.stdout[Symbol.asyncIterator]();
  let rest = Buffer.alloc(0);
  const more = async () => {
    const { value, done } = await chunks.next();
    if (done) throw new Error('git ended before it gave every file');
    return value;
  };
  try {
    for (const file of files) {
      git.stdin.write(`${file.oid}\n`);
      let end;
      while ((end = rest.indexOf(10)) < 0) rest = Buffer.concat([rest, await more()]);
      const [, type, size] = rest.subarray(0, end).toString().split(' ');
      if (type !== 'blob') throw new Error(`git has no contents for ${file.path}`);
      rest = rest.subarray(end + 1);
      const need = Number(size) + 1; // git ends each file with a line break
      const parts = [rest];
      let have = rest.length;
      while (have < need) {
        const chunk = await more();
        parts.push(chunk);
        have += chunk.length;
      }
      const all = parts.length === 1 ? rest : Buffer.concat(parts, have);
      rest = all.subarray(need);
      yield [file, all.subarray(0, need - 1)];
    }
  } finally {
    git.stdin.end();
    git.stdout.destroy();
    git.kill();
    await ended;
  }
}

const DOS_DATE = 0x0021; // 1 January 1980: the same code always makes the same ZIP

function localHeader(name, method, crc, packed, size) {
  const h = Buffer.alloc(30);
  h.writeUInt32LE(0x04034b50, 0);
  h.writeUInt16LE(20, 4);
  h.writeUInt16LE(0x0800, 6); // names are UTF-8
  h.writeUInt16LE(method, 8);
  h.writeUInt16LE(DOS_DATE, 12);
  h.writeUInt32LE(crc, 14);
  h.writeUInt32LE(packed, 18);
  h.writeUInt32LE(size, 22);
  h.writeUInt16LE(name.length, 26);
  return h;
}

function centralHeader(name, method, crc, packed, size, offset) {
  const h = Buffer.alloc(46);
  h.writeUInt32LE(0x02014b50, 0);
  h.writeUInt16LE(0x0314, 4); // made on Unix, so the mode below counts
  h.writeUInt16LE(20, 6);
  h.writeUInt16LE(0x0800, 8);
  h.writeUInt16LE(method, 10);
  h.writeUInt16LE(DOS_DATE, 14);
  h.writeUInt32LE(crc, 16);
  h.writeUInt32LE(packed, 20);
  h.writeUInt32LE(size, 24);
  h.writeUInt16LE(name.length, 28);
  h.writeUInt32LE((0o100644 << 16) >>> 0, 38);
  h.writeUInt32LE(offset, 42);
  return h;
}

const mb = (n) => `${(n / 1024 / 1024).toFixed(1)} MB`;

export async function pack(cwd, commit, target, limits = LIMITS) {
  const { files, notFiles } = await filesOf(cwd, commit);
  const largest = () =>
    [...files].sort((a, b) => b.size - a.size).slice(0, 15).map((f) => `${mb(f.size)}  ${f.path}`);
  const tooLarge = (why) => Object.assign(new NotChecked('too_large', why), { largest: largest() });

  const taken = files.filter((f) => f.size <= limits.file);
  const over = files.filter((f) => f.size > limits.file).map((f) => f.path);
  if (!taken.length) throw new NotChecked('no_code', 'The commit has no files.');
  if (taken.length > limits.entries) {
    throw tooLarge(`The commit has ${taken.length} files; at most ${limits.entries} can be sent.`);
  }
  const total = taken.reduce((n, f) => n + f.size, 0);
  if (total > limits.total) throw tooLarge(`The code is ${mb(total)}; at most ${mb(limits.total)} can be sent.`);

  const zip = await open(target, 'w');
  const central = [];
  let offset = 0;
  const write = async (...buffers) => {
    for (const b of buffers) {
      await zip.writeFile(b); // at the current position, and all of it
      offset += b.length;
    }
    if (offset > limits.archive) {
      throw tooLarge(`The packed code is over ${mb(limits.archive)}, the most that can be sent.`);
    }
  };
  const add = async (path, data) => {
    const name = Buffer.from(path, 'utf8');
    const crc = crc32(data);
    let packed = deflateRawSync(data);
    // A large file that shrinks to almost nothing looks like a ZIP bomb to the server, so it goes as it is.
    const method = packed.length * 100 < data.length || packed.length >= data.length ? 0 : 8;
    if (method === 0) packed = data;
    central.push(centralHeader(name, method, crc, packed.length, data.length, offset), name);
    await write(localHeader(name, method, crc, packed.length, data.length), name, packed);
  };
  try {
    for await (const [file, data] of contents(cwd, taken)) await add(file.path, data);
    let entries = taken.length;
    // UbiSAST drops a single top folder from the paths, because downloads often have one. Here every path must
    // stay as it is in the repository, so a code base that sits in one folder gets an empty file beside it.
    if (new Set(taken.map((f) => (f.path.includes('/') ? `${f.path.split('/')[0]}/` : f.path))).size === 1) {
      await add('.ubisast-root', Buffer.alloc(0));
      entries += 1;
    }
    const start = offset;
    for (const b of central) await write(b);
    const end = Buffer.alloc(22);
    end.writeUInt32LE(0x06054b50, 0);
    end.writeUInt16LE(entries, 8);
    end.writeUInt16LE(entries, 10);
    end.writeUInt32LE(offset - start, 12);
    end.writeUInt32LE(start, 16);
    await write(end);
  } finally {
    await zip.close();
  }
  return { files: taken.length, bytes: offset, over, notFiles };
}
