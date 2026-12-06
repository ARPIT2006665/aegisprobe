import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanGitHubWorkflow, scanSastDirectory, scanSourceCode } from '../src/scanners/sastScanner.js';

test('scanSourceCode detects dangerous JS/TS sinks while ignoring comments and regex rules', () => {
  const vulnerableJs = [
    "import { exec } from 'node:child_process';",
    'export function badHandler(req, res, db) {',
    '  exec(`ls ${req.query.dir}`);',
    '  db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);',
    '  Object.assign(globalConfig, req.body);',
    '  res.redirect(req.query.next);',
    '  return eval(req.query.expr);',
    '}',
  ].join('\n');

  const findings = scanSourceCode(vulnerableJs, 'src/routes/admin.js');
  const ids = new Set(findings.map((f) => f.id));

  assert.ok(ids.has('SAST-JS-CMD-INJECTION'));
  assert.ok(ids.has('SAST-JS-SQLI'));
  assert.ok(ids.has('SAST-JS-PROTOTYPE-POLLUTION'));
  assert.ok(ids.has('SAST-JS-OPEN-REDIRECT'));
  assert.ok(ids.has('SAST-JS-CODE-EXEC'));

  const suppressedJs = [
    '// eval(userInput) is forbidden in comments',
    'const legacy = eval(expr); // aegis-ignore',
    'const ruleSpec = { pattern: /eval\\(/ };',
  ].join('\n');
  assert.equal(scanSourceCode(suppressedJs, 'src/clean.js').length, 0);
});

test('scanSourceCode detects Python & Jinja sinks without flagging SafeLoader', () => {
  const vulnPy = [
    'import subprocess, pickle, yaml',
    '@csrf_exempt',
    'def run_job(req):',
    '    subprocess.run(req.args["cmd"], shell=True)',
    '    pickle.loads(req.data)',
    '    yaml.load(req.data)',
    '    return render_template_string(req.args["tpl"])',
  ].join('\n');

  const ids = new Set(scanSourceCode(vulnPy, 'app/views.py').map((f) => f.id));
  assert.ok(ids.has('SAST-PY-DJANGO-CSRF'));
  assert.ok(ids.has('SAST-PY-CMD-INJECTION'));
  assert.ok(ids.has('SAST-PY-DESERIALIZE'));
  assert.ok(ids.has('SAST-PY-SSTI'));

  const safePy = [
    'import yaml, json',
    'data = yaml.load(raw_text, Loader=yaml.SafeLoader)',
    'obj = json.loads(raw_text)',
  ].join('\n');
  assert.equal(scanSourceCode(safePy, 'app/safe.py').length, 0);
});

test('scanGitHubWorkflow flags pwn-request, script injection, unpinned actions, and secret exfil', () => {
  const unsafeWorkflow = [
    'name: Unsafe PR Workflow',
    'on:',
    '  pull_request_target:',
    'permissions: write-all',
    'jobs:',
    '  test:',
    '    runs-on: self-hosted',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '        with:',
    '          ref: ${{ github.event.pull_request.head.sha }}',
    '      - uses: acme/custom-scanner@main',
    '      - run: |',
    '          echo "${{ github.event.issue.title }}"',
    '          echo "::set-output name=res::ok"',
    '          echo "${{ secrets.PROD_TOKEN }}"',
  ].join('\n');

  const ids = new Set(scanGitHubWorkflow(unsafeWorkflow, '.github/workflows/unsafe.yml').map((f) => f.id));
  assert.ok(ids.has('CICD-GHA-PWN-REQUEST'));
  assert.ok(ids.has('CICD-GHA-PERMISSIVE-TOKEN'));
  assert.ok(ids.has('CICD-GHA-SELF-HOSTED-PR'));
  assert.ok(ids.has('CICD-GHA-UNPINNED-ACTION'));
  assert.ok(ids.has('CICD-GHA-SCRIPT-INJECTION'));
  assert.ok(ids.has('CICD-GHA-WORKFLOW-CMD-INJECTION'));
  assert.ok(ids.has('CICD-GHA-SECRET-EXFIL'));

  const safeWorkflow = [
    'name: Clean CI',
    'on: [push]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: npm test',
  ].join('\n');
  assert.equal(scanGitHubWorkflow(safeWorkflow, '.github/workflows/clean.yml').length, 0);
});

test('scanSastDirectory scans workflows and skips tests by default unless includeTests is set', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-sast-'));
  try {
    await fs.mkdir(path.join(tmpDir, '.github', 'workflows'), { recursive: true });
    await fs.mkdir(path.join(tmpDir, 'test'), { recursive: true });
    await fs.writeFile(
      path.join(tmpDir, '.github', 'workflows', 'ci.yml'),
      'on: [push]\npermissions: write-all\n',
      'utf8',
    );
    await fs.writeFile(path.join(tmpDir, 'test', 'fixture.js'), 'eval(x);\n', 'utf8');

    const defaultRes = await scanSastDirectory(tmpDir);
    assert.equal(defaultRes.filesScanned, 1);
    assert.ok(defaultRes.findings.some((f) => f.id === 'CICD-GHA-PERMISSIVE-TOKEN'));
    assert.equal(defaultRes.findings.some((f) => f.id === 'SAST-JS-CODE-EXEC'), false);

    const withTestsRes = await scanSastDirectory(tmpDir, { includeTests: true });
    assert.equal(withTestsRes.filesScanned, 2);
    assert.ok(withTestsRes.findings.some((f) => f.id === 'SAST-JS-CODE-EXEC'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('scanSourceCode detects Go, Java, and PHP SAST sinks', () => {
  const goCode = [
    'cmd := exec.Command("sh", "-c", userCmd)',
    'rows, _ := db.Query(fmt.Sprintf("SELECT * FROM items WHERE id=%s", id))',
    'out := template.HTML(untrustedInput)',
  ].join('\n');
  const goIds = new Set(scanSourceCode(goCode, 'cmd/server.go').map((f) => f.id));
  assert.ok(goIds.has('SAST-GO-CMD-INJECTION'));
  assert.ok(goIds.has('SAST-GO-SQLI'));
  assert.ok(goIds.has('SAST-GO-TEMPLATE-XSS'));

  const javaCode = [
    'Runtime.getRuntime().exec(cmd);',
    'ObjectInputStream ois = new ObjectInputStream(in);',
    'stmt.executeQuery("SELECT * FROM users WHERE name=" + user);',
  ].join('\n');
  const javaIds = new Set(scanSourceCode(javaCode, 'App.java').map((f) => f.id));
  assert.ok(javaIds.has('SAST-JAVA-CMD-INJECTION'));
  assert.ok(javaIds.has('SAST-JAVA-DESERIALIZE'));
  assert.ok(javaIds.has('SAST-JAVA-SQLI'));

  const phpCode = [
    '<?php',
    'shell_exec($_GET["cmd"]);',
    '$data = unserialize($_POST["blob"]);',
    'mysqli_query($conn, "SELECT * FROM users WHERE id=" . $_GET["id"]);',
  ].join('\n');
  const phpIds = new Set(scanSourceCode(phpCode, 'index.php').map((f) => f.id));
  assert.ok(phpIds.has('SAST-PHP-CMD-INJECTION'));
  assert.ok(phpIds.has('SAST-PHP-DESERIALIZE'));
  assert.ok(phpIds.has('SAST-PHP-SQLI'));
});

test('scanSourceCode tracks multi-line taint flows and detects Solidity, C#, and Ruby sinks', () => {
  const taintJs = [
    "import { exec } from 'node:child_process';",
    'function runUserAction(req, res, db) {',
    '  const targetId = req.query.id;',
    '  const safeNum = parseInt(req.query.num, 10);',
    '  db.query("SELECT * FROM orders WHERE id = " + targetId);',
    '  db.query("SELECT * FROM orders WHERE n = " + safeNum);',
    '  exec(targetId);',
    '}',
  ].join('\n');
  const taintIds = new Set(scanSourceCode(taintJs, 'routes/orders.js').map((f) => f.id));
  assert.ok(taintIds.has('SAST-TAINT-JS-SQLI'));
  assert.ok(taintIds.has('SAST-TAINT-JS-CMD'));

  const solCode = [
    'require(tx.origin == owner);',
    'impl.delegatecall(data);',
    'uint r = uint(keccak256(abi.encodePacked(block.timestamp)));',
  ].join('\n');
  const solIds = new Set(scanSourceCode(solCode, 'Vault.sol').map((f) => f.id));
  assert.ok(solIds.has('SAST-SOL-TX-ORIGIN'));
  assert.ok(solIds.has('SAST-SOL-UNCHECKED-DELEGATECALL'));
  assert.ok(solIds.has('SAST-SOL-WEAK-RANDOMNESS'));

  const csIds = new Set(scanSourceCode('new BinaryFormatter().Deserialize(s); Process.Start(x);', 'Svc.cs').map((f) => f.id));
  assert.ok(csIds.has('SAST-CS-DESERIALIZE'));
  assert.ok(csIds.has('SAST-CS-CMD-INJECTION'));

  const rbIds = new Set(scanSourceCode('YAML.load(payload)\nhtml = rawInput.html_safe', 'app.rb').map((f) => f.id));
  assert.ok(rbIds.has('SAST-RB-DESERIALIZE'));
  assert.ok(rbIds.has('SAST-RB-XSS'));
});
