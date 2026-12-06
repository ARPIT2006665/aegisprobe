import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { auditIacContent, auditIacDirectory } from '../src/scanners/iacAuditor.js';

test('auditIacContent flags insecure Dockerfile instructions without false positives on USER node', () => {
  const badDockerfile = [
    'FROM node:latest',
    'ADD https://example.com/agent.tar.gz /tmp/agent.tar.gz',
    'RUN curl -sSL https://example.com/install.sh | bash',
    'ENV DB_PASSWORD=hardcoded_dev_pw',
    'USER root',
  ].join('\n');

  const badIds = new Set(auditIacContent(badDockerfile, 'Dockerfile').map((f) => f.id));
  assert.ok(badIds.has('IAC-DOCKER-LATEST-TAG'));
  assert.ok(badIds.has('IAC-DOCKER-ADD-REMOTE'));
  assert.ok(badIds.has('IAC-DOCKER-CURL-PIPE-SHELL'));
  assert.ok(badIds.has('IAC-DOCKER-SECRET-ENV'));
  assert.ok(badIds.has('IAC-DOCKER-ROOT-USER'));

  const cleanDockerfile = [
    'FROM node:22-alpine',
    'WORKDIR /app',
    'COPY package.json ./',
    'RUN chown -R node:node /app',
    'USER node',
    'CMD ["node", "bin/aegis.js"]',
  ].join('\n');
  assert.equal(auditIacContent(cleanDockerfile, 'Dockerfile').length, 0);
});

test('auditIacContent flags Terraform public S3, open ingress, unencrypted DB, and wildcard IAM', () => {
  const badTf = [
    'resource "aws_s3_bucket" "data" {',
    '  acl = "public-read"',
    '}',
    'resource "aws_security_group" "ssh" {',
    '  ingress {',
    '    from_port = 22',
    '    to_port = 22',
    '    cidr_blocks = ["0.0.0.0/0"]',
    '  }',
    '}',
    'resource "aws_db_instance" "db" {',
    '  publicly_accessible = true',
    '  storage_encrypted = false',
    '}',
    'resource "aws_iam_policy" "admin" {',
    '  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })',
    '}',
  ].join('\n');

  const ids = new Set(auditIacContent(badTf, 'infra/main.tf').map((f) => f.id));
  assert.ok(ids.has('IAC-TF-PUBLIC-S3'));
  assert.ok(ids.has('IAC-TF-OPEN-CIDR'));
  assert.ok(ids.has('IAC-TF-PUBLIC-DB'));
  assert.ok(ids.has('IAC-TF-UNENCRYPTED-STORAGE'));
  assert.ok(ids.has('IAC-TF-IAM-WILDCARD'));
});

test('auditIacDirectory scans Kubernetes manifests for privileged pods, docker.sock, and RBAC wildcards', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-iac-'));
  try {
    await fs.writeFile(
      path.join(tmpDir, 'deploy.yaml'),
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'spec:',
        '  containers:',
        '    - name: app',
        '      securityContext:',
        '        privileged: true',
        '        allowPrivilegeEscalation: true',
        '      volumeMounts:',
        '        - mountPath: /var/run/docker.sock',
        '  rules:',
        '    - verbs: ["*"]',
        '      resources: ["*"]',
      ].join('\n'),
      'utf8',
    );

    const res = await auditIacDirectory(tmpDir);
    assert.equal(res.filesScanned, 1);
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('IAC-K8S-PRIVILEGED'));
    assert.ok(ids.has('IAC-K8S-PRIV-ESCALATION'));
    assert.ok(ids.has('IAC-CONTAINER-DOCKER-SOCK'));
    assert.ok(ids.has('IAC-K8S-RBAC-WILDCARD'));

    const ansibleFindings = auditIacContent(
      'hosts: all\nbecome: yes\ntasks:\n  - shell: echo hi\n',
      'playbook.yml',
    );
    assert.ok(ansibleFindings.some((f) => f.id === 'IAC-ANSIBLE-BECOME-SHELL'));

    const cfnFindings = auditIacContent(
      'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  B:\n    Properties:\n      AccessControl: PublicRead\n',
      'template.yaml',
    );
    assert.ok(cfnFindings.some((f) => f.id === 'IAC-CFN-PUBLIC-EXPOSURE'));
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
